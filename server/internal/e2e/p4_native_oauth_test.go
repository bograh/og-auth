package e2e

import (
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestNativeAppSocialSignIn(t *testing.T) {
	e := newEnv(t)
	e.enableProvider("google")
	admin := e.adminClient()
	appID := e.newApp("native")
	const redirect = "com.example.app:/oauth2redirect"
	admin.expect(200, "PATCH", "/v1/admin/apps/"+appID.String(), map[string]any{"redirect_uris": []string{redirect}})

	verifier := strings.Repeat(strings.ReplaceAll(uuid.NewString(), "-", ""), 2)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	authorize := func(extra string) response {
		return e.client().do("GET", "/v1/oauth/google/authorize?app_id="+appID.String()+"&redirect_uri="+url.QueryEscape(redirect)+"&state=s1"+extra, nil)
	}

	// Native apps must bring their own PKCE challenge.
	if res := authorize(""); res.status != 400 || res.code(t) != "invalid_request" {
		t.Fatalf("no challenge: %d %s", res.status, res.body)
	}
	if res := authorize("&code_challenge=" + challenge + "&code_challenge_method=plain"); res.status != 400 {
		t.Fatalf("plain method: %d", res.status)
	}
	res := authorize("&code_challenge=" + challenge + "&code_challenge_method=S256")
	if res.status != 302 {
		t.Fatalf("authorize: %d %s", res.status, res.body)
	}
	authURL := res.header.Get("Location")
	u, _ := url.Parse(authURL)
	// The provider sees Og-Auth's own challenge, never the app's.
	if u.Query().Get("code_challenge") == challenge {
		t.Fatal("the app's challenge was forwarded to the provider")
	}

	email := uniqueEmail("phone")
	code := e.idp.approve(t, authURL, idpProfile{Sub: "g-" + email, Email: email, EmailVerified: true, Name: "Kwame"})
	cb := e.client().expect(302, "GET", "/v1/oauth/google/callback?code="+code+"&state="+u.Query().Get("state"), nil)
	if cb.header.Get("Set-Cookie") != "" {
		t.Fatal("a native sign-in set a cookie")
	}
	loc, _ := url.Parse(cb.header.Get("Location"))
	if !strings.HasPrefix(loc.String(), redirect+"?") || loc.Query().Get("og_action") != "oauth_code" || loc.Query().Get("state") != "s1" {
		t.Fatalf("redirect: %s", loc)
	}
	nativeCode := loc.Query().Get("og_token")

	// Without the verifier, an app that intercepted the redirect gets
	// nothing, and the attempt burns the code.
	thief := e.client()
	if r := thief.do("POST", "/v1/oauth/token", map[string]any{"app_id": appID, "code": nativeCode, "code_verifier": strings.Repeat("a", 64)}); r.status != 400 || r.code(t) != "invalid_grant" {
		t.Fatalf("wrong verifier: %d %s", r.status, r.body)
	}
	if r := thief.do("POST", "/v1/oauth/token", map[string]any{"app_id": appID, "code": nativeCode, "code_verifier": verifier}); r.status != 400 {
		t.Fatalf("code reused after a failed attempt: %d", r.status)
	}

	// A fresh round trip, redeemed properly: tokens in the body.
	res = authorize("&code_challenge=" + challenge + "&code_challenge_method=S256")
	authURL = res.header.Get("Location")
	u, _ = url.Parse(authURL)
	code = e.idp.approve(t, authURL, idpProfile{Sub: "g-" + email, Email: email, EmailVerified: true, Name: "Kwame"})
	loc, _ = url.Parse(e.client().expect(302, "GET", "/v1/oauth/google/callback?code="+code+"&state="+u.Query().Get("state"), nil).header.Get("Location"))
	app := e.client()
	done := app.expect(200, "POST", "/v1/oauth/token", map[string]any{"app_id": appID, "code": loc.Query().Get("og_token"), "code_verifier": verifier})
	body := done.json(t)
	if body["status"] != "authenticated" || body["refresh_token"] == nil {
		t.Fatalf("exchange: %v", body)
	}
	app.adopt(done)
	if me := app.expect(200, "GET", "/v1/me", nil).json(t); me["email"] != email {
		t.Fatalf("me: %v", me)
	}
	// The code was for this app only.
	if r := e.client().do("POST", "/v1/oauth/token", map[string]any{"app_id": e.newApp("native"), "code": loc.Query().Get("og_token"), "code_verifier": verifier}); r.status != 400 {
		t.Fatalf("redeemed twice or by another app: %d", r.status)
	}

	// Browser apps keep the cookie flow and may not send a challenge.
	spa := e.newApp("spa", spaOrigin)
	if r := e.browser().do("GET", "/v1/oauth/google/authorize?app_id="+spa.String()+"&redirect_uri="+url.QueryEscape(spaCallback)+
		"&code_challenge="+challenge+"&code_challenge_method=S256", nil); r.status != 400 {
		t.Fatalf("challenge from a browser app: %d", r.status)
	}
}
