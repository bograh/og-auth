package e2e

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// signInRP runs the code flow and returns the token response.
func (o *oidcSetup) signInRP(t *testing.T) map[string]any {
	t.Helper()
	p := newPKCE()
	cb := o.approve(t, o.authorize(t, url.Values{"code_challenge": {p.challenge}, "code_challenge_method": {"S256"}}))
	st, tok := o.exchange(t, cb.Query().Get("code"), p.verifier)
	if st != 200 {
		t.Fatalf("token: %d %v", st, tok)
	}
	return tok
}

func TestOIDCRelyingPartyOptions(t *testing.T) {
	e := newEnv(t)
	o := newOIDCSetup(t, e, true)
	op := e.operator()
	path := "/v1/admin/apps/" + o.client.String() + "/oidc-client"

	// A logout receiver for back-channel logout.
	var mu sync.Mutex
	var logoutTokens []string
	rp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		logoutTokens = append(logoutTokens, r.PostForm.Get("logout_token"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(rp.Close)

	if res := op.do("PUT", path, map[string]any{"subject_type": "secret"}); res.status != 422 {
		t.Fatalf("bad subject type: %d", res.status)
	}
	if res := op.do("PUT", "/v1/admin/apps/"+o.portal.String()+"/oidc-client", map[string]any{"subject_type": "pairwise"}); res.status != 404 {
		t.Fatalf("options on a first-party app: %d", res.status)
	}
	opts := op.expect(200, "PUT", path, map[string]any{"subject_type": "pairwise",
		"post_logout_redirect_uris": []string{"https://rp.example.com/bye"}, "backchannel_logout_uri": rp.URL + "/logout"}).json(t)
	if opts["subject_type"] != "pairwise" {
		t.Fatalf("options: %v", opts)
	}

	// Pairwise: the client sees its own stable ID, never the user ID.
	userID := o.user.expect(200, "GET", "/v1/me", nil).json(t)["id"].(string)
	tok := o.signInRP(t)
	ctx := context.Background()
	verifier := oidc.NewVerifier("http://auth.test", oidc.NewRemoteKeySet(ctx, e.srv.URL+"/.well-known/jwks.json"),
		&oidc.Config{ClientID: o.client.String(), SupportedSigningAlgs: []string{"EdDSA"}})
	idt, err := verifier.Verify(ctx, tok["id_token"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if idt.Subject == userID || idt.Subject == "" {
		t.Fatalf("pairwise sub: %s (user %s)", idt.Subject, userID)
	}
	c := e.client()
	c.access = tok["access_token"].(string)
	if ui := c.expect(200, "GET", "/oauth2/userinfo", nil).json(t); ui["sub"] != idt.Subject {
		t.Fatalf("userinfo sub: %v", ui["sub"])
	}
	if c.claims()["sub"] != idt.Subject {
		t.Fatalf("access token sub: %v", c.claims()["sub"])
	}
	if again := o.signInRP(t); jwtSub(t, again["id_token"].(string)) != idt.Subject {
		t.Fatal("pairwise sub not stable")
	}

	// Introspection (RFC 7662): the client's own tokens only.
	form := url.Values{"token": {tok["access_token"].(string)}}
	st, in := e.form(t, "/oauth2/introspect", form, o.client.String(), o.secret)
	if st != 200 || in["active"] != true || in["sub"] != idt.Subject || in["client_id"] != o.client.String() || !strings.Contains(in["scope"].(string), "openid") {
		t.Fatalf("introspect: %d %v", st, in)
	}
	if st, in := e.form(t, "/oauth2/introspect", url.Values{"token": {o.user.access}}, o.client.String(), o.secret); st != 200 || in["active"] != false {
		t.Fatalf("a first-party token: %d %v", st, in)
	}
	if st, _ := e.form(t, "/oauth2/introspect", form, o.client.String(), "wrong"); st != 401 {
		t.Fatalf("bad client secret: %d", st)
	}

	// RP-initiated logout ends the session and returns to the RP.
	hint := tok["id_token"].(string)
	bad := e.client().do("GET", "/oauth2/logout?"+url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {"https://evil.example/"}}.Encode(), nil)
	if bad.status != 400 || !strings.Contains(bad.header.Get("Content-Type"), "text/html") {
		t.Fatalf("unregistered post-logout URI: %d", bad.status)
	}
	res := e.client().do("GET", "/oauth2/logout?"+url.Values{"id_token_hint": {hint}, "post_logout_redirect_uri": {"https://rp.example.com/bye"}, "state": {"s1"}}.Encode(), nil)
	if res.status != 303 || res.header.Get("Location") != "https://rp.example.com/bye?state=s1" {
		t.Fatalf("logout: %d %s", res.status, res.header.Get("Location"))
	}
	c.expect(401, "GET", "/oauth2/userinfo", nil)
	if st, in := e.form(t, "/oauth2/introspect", form, o.client.String(), o.secret); st != 200 || in["active"] != false {
		t.Fatalf("after logout: %v", in)
	}
	if res := e.client().do("GET", "/oauth2/logout?id_token_hint=garbage", nil); res.status != 400 {
		t.Fatalf("garbage hint: %d", res.status)
	}

	// Back-channel logout: the RP hears about it with a signed logout token.
	sid := jwtClaim(t, hint, "sid")
	var got string
	deadline := time.Now().Add(15 * time.Second)
	for got == "" && time.Now().Before(deadline) {
		mu.Lock()
		for _, lt := range logoutTokens {
			if jwtClaim(t, lt, "sid") == sid {
				got = lt
			}
		}
		mu.Unlock()
		time.Sleep(100 * time.Millisecond)
	}
	if got == "" {
		t.Fatal("no back-channel logout token")
	}
	parsed, err := jwt.ParseSigned(got, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil || parsed.Headers[0].ExtraHeaders["typ"] != "logout+jwt" {
		t.Fatalf("logout token header: %v", err)
	}
	var lc map[string]any
	_ = parsed.UnsafeClaimsWithoutVerification(&lc)
	if lc["sub"] != idt.Subject || lc["aud"] != o.client.String() || lc["nonce"] != nil || lc["events"] == nil {
		t.Fatalf("logout token: %v", lc)
	}
	// Sent once only.
	time.Sleep(4 * time.Second)
	mu.Lock()
	n := 0
	for _, lt := range logoutTokens {
		if jwtClaim(t, lt, "sid") == sid {
			n++
		}
	}
	mu.Unlock()
	if n != 1 {
		t.Fatalf("logout token sent %d times", n)
	}
}

func jwtSub(t *testing.T, token string) string { return jwtClaim(t, token, "sub") }

func jwtClaim(t *testing.T, token, name string) string {
	t.Helper()
	v, _ := jwtPayload(t, token)[name].(string)
	return v
}

func TestOIDCPushedAuthorizationRequests(t *testing.T) {
	e := newEnv(t)
	o := newOIDCSetup(t, e, true)
	p := newPKCE()
	params := url.Values{"response_type": {"code"}, "redirect_uri": {rpRedirect}, "scope": {"openid email"}, "state": {"par-state"},
		"code_challenge": {p.challenge}, "code_challenge_method": {"S256"}}

	if st, body := e.form(t, "/oauth2/par", params, o.client.String(), "wrong"); st != 401 || body["error"] != "invalid_client" {
		t.Fatalf("bad client: %d %v", st, body)
	}
	bad := url.Values{}
	for k, v := range params {
		bad[k] = v
	}
	bad.Set("redirect_uri", "https://evil.example/cb")
	if st, body := e.form(t, "/oauth2/par", bad, o.client.String(), o.secret); st != 400 || body["error"] != "invalid_request" {
		t.Fatalf("unregistered redirect: %d %v", st, body)
	}
	bad.Set("redirect_uri", rpRedirect)
	bad.Del("code_challenge")
	if st, _ := e.form(t, "/oauth2/par", bad, o.client.String(), o.secret); st != 400 {
		t.Fatalf("no PKCE: %d", st)
	}

	st, pushed := e.form(t, "/oauth2/par", params, o.client.String(), o.secret)
	uri, _ := pushed["request_uri"].(string)
	if st != 201 || !strings.HasPrefix(uri, "urn:ietf:params:oauth:request_uri:") || pushed["expires_in"].(float64) < 10 {
		t.Fatalf("par: %d %v", st, pushed)
	}
	authorize := func() response {
		return e.client().do("GET", "/oauth2/authorize?"+url.Values{"client_id": {o.client.String()}, "request_uri": {uri}}.Encode(), nil)
	}
	res := authorize()
	loc, _ := url.Parse(res.header.Get("Location"))
	if res.status != 302 || loc.Query().Get("og_action") != "authorize" {
		t.Fatalf("authorize with request_uri: %d %s", res.status, res.body)
	}
	cb := o.approve(t, loc)
	if cb.Query().Get("state") != "par-state" {
		t.Fatalf("callback: %s", cb)
	}
	if st, tok := o.exchange(t, cb.Query().Get("code"), p.verifier); st != 200 || !strings.Contains(tok["scope"].(string), "email") {
		t.Fatalf("exchange: %d %v", st, tok)
	}
	// Single use, and bound to its client.
	if res := authorize(); res.status != 400 {
		t.Fatalf("request_uri reused: %d", res.status)
	}
	_, pushed = e.form(t, "/oauth2/par", params, o.client.String(), o.secret)
	other := newOIDCSetup(t, e, false)
	if res := e.client().do("GET", "/oauth2/authorize?"+url.Values{"client_id": {other.client.String()}, "request_uri": {pushed["request_uri"].(string)}}.Encode(), nil); res.status != 400 {
		t.Fatalf("another client's request_uri: %d", res.status)
	}
	if d := e.client().expect(200, "GET", "/.well-known/openid-configuration", nil).json(t); d["pushed_authorization_request_endpoint"] != "http://auth.test/oauth2/par" {
		t.Fatalf("discovery: %v", d["pushed_authorization_request_endpoint"])
	}
}

func TestOIDCDynamicRegistration(t *testing.T) {
	e := newEnv(t)
	newOIDCSetup(t, e, false) // the project's portal
	register := func(token string, body map[string]any) response {
		c := e.client()
		c.access = token
		return c.do("POST", "/oauth2/register", body)
	}
	body := map[string]any{"client_name": "Wiki", "redirect_uris": []string{"https://wiki.example.com/cb"}, "subject_type": "pairwise",
		"post_logout_redirect_uris": []string{"https://wiki.example.com/"}}

	if res := register("", body); res.status != 401 {
		t.Fatalf("no initial access token: %d", res.status)
	}
	if res := register(e.apiKey("apps:read"), body); res.status != 401 {
		t.Fatalf("a key without apps:write: %d", res.status)
	}
	key := e.apiKey("apps:write")
	if res := register(key, map[string]any{"redirect_uris": []string{"https://x.example/*"}}); res.status != 400 || !strings.Contains(string(res.body), "invalid_redirect_uri") {
		t.Fatalf("wildcard redirect: %d %s", res.status, res.body)
	}
	if res := register(key, map[string]any{"redirect_uris": []string{"https://x.example/cb"}, "grant_types": []string{"implicit"}}); res.status != 400 {
		t.Fatalf("implicit grant: %d", res.status)
	}
	res := register(key, body)
	reg := res.json(t)
	if res.status != 201 || reg["client_secret"] == nil || reg["subject_type"] != "pairwise" || reg["client_name"] != "Wiki" {
		t.Fatalf("register: %d %v", res.status, reg)
	}
	// It works as a confidential client straight away.
	if st, _ := e.form(t, "/oauth2/par", url.Values{"response_type": {"code"}, "redirect_uri": {"https://wiki.example.com/cb"}, "scope": {"openid"},
		"code_challenge": {newPKCE().challenge}, "code_challenge_method": {"S256"}}, reg["client_id"].(string), reg["client_secret"].(string)); st != 201 {
		t.Fatalf("registered client can't push a request: %d", st)
	}
	public := register(key, map[string]any{"redirect_uris": []string{"com.example.app:/cb"}, "token_endpoint_auth_method": "none"}).json(t)
	if public["client_secret"] != nil {
		t.Fatalf("public client got a secret: %v", public)
	}
}
