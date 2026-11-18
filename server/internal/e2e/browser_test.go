package e2e

import (
	"net/http"
	"strings"
	"testing"

	"github.com/og-auth/og-auth/server/internal/config"
)

const spaOrigin = "https://app.example.com"

// browser returns a client that behaves like a page on the SPA's origin.
func (e *env) browser() *client {
	c := e.client()
	c.origin = spaOrigin
	return c
}

func TestBrowserAppUsesHttpOnlyRefreshCookie(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("spa", spaOrigin)
	c := e.browser()
	email := c.register(appID)

	res := c.signIn(appID, email, goodPass)
	body := res.json(t)
	if _, inBody := body["refresh_token"]; inBody {
		t.Fatal("browser app received the refresh token in the response body")
	}
	ck := c.cookies()["og_rt"]
	if ck == nil || !strings.HasPrefix(ck.Value, "rt_") {
		t.Fatalf("refresh cookie missing: %v", c.cookies())
	}
	raw := res.header.Get("Set-Cookie")
	for _, attr := range []string{"HttpOnly", "SameSite=Lax", "Path=/"} {
		if !strings.Contains(raw, attr) {
			t.Errorf("refresh cookie lacks %s: %s", attr, raw)
		}
	}
	if res.header.Get("Cache-Control") != "no-store" {
		t.Errorf("token response is cacheable: %q", res.header.Get("Cache-Control"))
	}

	// Refreshing with the cookie needs the CSRF token...
	if r := c.do("POST", "/v1/token/refresh", nil, noAuth()); r.status != 403 || r.code(t) != "csrf_failed" {
		t.Fatalf("cookie refresh without CSRF token: %d %s", r.status, r.body)
	}
	c.csrf = c.expect(200, "GET", "/v1/csrf", nil).json(t)["csrf_token"].(string)
	before := c.cookies()["og_rt"].Value
	c.adopt(c.expect(200, "POST", "/v1/token/refresh", nil, noAuth()))
	if after := c.cookies()["og_rt"].Value; after == before {
		t.Fatal("refresh cookie not rotated")
	}
	c.expect(200, "GET", "/v1/me", nil)

	// ...and an allowed Origin. A forged cross-site request carries the
	// cookies but comes from somewhere else.
	if r := c.do("POST", "/v1/token/refresh", nil, noAuth(), withHeader("Origin", "https://evil.example")); r.status != 403 {
		t.Fatalf("cross-site refresh accepted: %d", r.status)
	}
	if r := c.do("POST", "/v1/token/refresh", nil, noAuth(), withHeader("X-CSRF-Token", "guess")); r.status != 403 {
		t.Fatalf("wrong CSRF token accepted: %d", r.status)
	}
	if r := c.do("POST", "/v1/token/refresh", nil, noAuth(), func(r *http.Request) { r.Header.Del("Origin") }); r.status != 403 {
		t.Fatalf("refresh without Origin or Referer accepted: %d", r.status)
	}

	// Sign-out revokes the session and clears the cookie.
	sign := c.expect(204, "POST", "/v1/signout", nil)
	if !strings.Contains(sign.header.Get("Set-Cookie"), "Max-Age=0") {
		t.Errorf("sign-out did not clear the cookie: %s", sign.header.Get("Set-Cookie"))
	}
	if r := c.do("GET", "/v1/me", nil); r.status != 401 {
		t.Fatalf("signed-out access token still works: %d", r.status)
	}
	// Idempotent.
	c.expect(204, "POST", "/v1/signout", nil, noAuth())
}

func TestSecureCookiesOnHTTPS(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		c.Server.PublicURL = "https://auth.example.com"
		c.Security.CookieSameSite = "strict"
	})
	appID := e.newApp("spa", spaOrigin)
	c := e.browser()
	email := c.register(appID)
	res := c.expect(200, "POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": goodPass})
	raw := res.header.Get("Set-Cookie")
	for _, attr := range []string{"__Host-og_rt=", "Secure", "HttpOnly", "SameSite=Strict", "Path=/"} {
		if !strings.Contains(raw, attr) {
			t.Errorf("cookie lacks %s: %s", attr, raw)
		}
	}
	if strings.Contains(raw, "Domain=") {
		t.Errorf("__Host- cookie must not set Domain: %s", raw)
	}
}

func TestCORS(t *testing.T) {
	e := newEnv(t)
	e.newApp("spa", spaOrigin)
	c := e.client()

	preflight := func(origin string) response {
		return c.do("OPTIONS", "/v1/signin/password", nil, withHeader("Origin", origin),
			withHeader("Access-Control-Request-Method", "POST"), withHeader("Access-Control-Request-Headers", "content-type"))
	}
	ok := preflight(spaOrigin)
	if ok.status != 204 || ok.header.Get("Access-Control-Allow-Origin") != spaOrigin || ok.header.Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("allowed origin preflight: %d %v", ok.status, ok.header)
	}
	if !strings.Contains(ok.header.Get("Vary"), "Origin") {
		t.Error("Vary: Origin missing; a cache could serve one origin's CORS answer to another")
	}
	// Every method the browser SDK sends must pass a preflight, PUT included:
	// <OrganizationSwitcher> switches with PUT /v1/me/organization.
	allowed := ok.header.Get("Access-Control-Allow-Methods")
	for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
		if !strings.Contains(allowed, m) {
			t.Errorf("Access-Control-Allow-Methods %q lacks %s", allowed, m)
		}
	}
	// Exact match only: no suffix, prefix, scheme or port tricks (SEC-9).
	for _, origin := range []string{
		"https://evil.example", "https://app.example.com.evil.example", "https://evilapp.example.com",
		"http://app.example.com", "https://app.example.com:8443", "null",
	} {
		res := preflight(origin)
		if res.status != 403 || res.header.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("origin %q: status %d, ACAO %q", origin, res.status, res.header.Get("Access-Control-Allow-Origin"))
		}
		get := c.do("GET", "/v1/csrf", nil, withHeader("Origin", origin))
		if get.header.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("origin %q can read /v1/csrf", origin)
		}
	}
	// Public keys are readable from anywhere, without credentials.
	jwks := c.do("GET", "/.well-known/jwks.json", nil, withHeader("Origin", "https://anything.example"))
	if jwks.header.Get("Access-Control-Allow-Origin") != "*" || jwks.header.Get("Access-Control-Allow-Credentials") != "" {
		t.Errorf("jwks CORS headers: %v", jwks.header)
	}
}

func TestPublicAppInfo(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("spa", spaOrigin)
	c := e.client()
	info := c.expect(200, "GET", "/v1/apps/"+appID.String(), nil).json(t)
	// Only what a sign-in screen needs: no origins, redirect URIs or settings.
	for k := range info {
		if k != "id" && k != "name" && k != "providers" && k != "oidc_providers" && k != "appearance" {
			t.Fatalf("public app info exposes %q: %v", k, info)
		}
	}
	if info["name"] != "Acme spa" {
		t.Fatalf("public app info: %v", info)
	}
	c.expect(404, "GET", "/v1/apps/00000000-0000-0000-0000-000000000000", nil)
	// Machine-to-machine apps have no sign-in screen.
	m2m := e.newApp("m2m")
	c.expect(404, "GET", "/v1/apps/"+m2m.String(), nil)
}

func TestRequestBodyHandling(t *testing.T) {
	e := newEnv(t)
	c := e.client()
	raw := func(contentType, body string) response {
		req, _ := http.NewRequest("POST", e.srv.URL+"/v1/signin/password", strings.NewReader(body))
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("X-Forwarded-For", c.ip)
		res, err := c.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		return response{status: res.StatusCode, header: res.Header}
	}
	if r := raw("text/plain", `{}`); r.status != 415 {
		t.Errorf("wrong content type: %d", r.status)
	}
	if r := raw("application/json", `{not json`); r.status != 400 {
		t.Errorf("malformed JSON: %d", r.status)
	}
	if r := raw("application/json", `{} {}`); r.status != 400 {
		t.Errorf("trailing data: %d", r.status)
	}
	if r := raw("application/json", `{"email":"`+strings.Repeat("a", 2<<20)+`"}`); r.status != 413 {
		t.Errorf("oversized body: %d", r.status)
	}
}
