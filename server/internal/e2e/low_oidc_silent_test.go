package e2e

import (
	"net/url"
	"testing"
)

func TestOIDCSilentSignIn(t *testing.T) {
	e := newEnv(t)
	o := newOIDCSetup(t, e, true)
	silent := func() *url.URL {
		return o.authorize(t, url.Values{"code_challenge": {newPKCE().challenge}, "code_challenge_method": {"S256"}, "prompt": {"none"}})
	}
	decide := func(loc *url.URL) *url.URL {
		t.Helper()
		to := o.user.expect(200, "POST", "/v1/oauth2/requests/"+loc.Query().Get("og_token")+"/decision", map[string]any{"approve": true}).json(t)["redirect_to"].(string)
		u, _ := url.Parse(to)
		return u
	}

	if loc := o.authorize(t, url.Values{"code_challenge": {newPKCE().challenge}, "code_challenge_method": {"S256"}, "prompt": {"none login"}}); loc.Query().Get("error") != "invalid_request" {
		t.Fatalf("prompt=none with login: %s", loc)
	}

	// The portal is told the request is silent.
	loc := silent()
	if loc.Query().Get("og_prompt") != "none" || loc.Query().Get("og_action") != "authorize" {
		t.Fatalf("portal URL: %s", loc)
	}
	// Signed in, but no consent yet: consent_required, nothing shown.
	if cb := decide(loc); cb.Query().Get("error") != "consent_required" || cb.Query().Get("state") != "xyz" {
		t.Fatalf("without consent: %s", cb)
	}
	// After an interactive approval, silent sign-in returns a code.
	o.approve(t, o.authorize(t, url.Values{"code_challenge": {newPKCE().challenge}, "code_challenge_method": {"S256"}}))
	if cb := decide(silent()); cb.Query().Get("code") == "" {
		t.Fatalf("with consent: %s", cb)
	}

	// Nobody signed in to the portal: login_required, without a token.
	loc = silent()
	id := loc.Query().Get("og_token")
	to := e.client().expect(200, "POST", "/v1/oauth2/requests/"+id+"/silent-failure", nil).json(t)["redirect_to"].(string)
	if cb, _ := url.Parse(to); cb.Query().Get("error") != "login_required" || cb.Host != "rp.example.com" {
		t.Fatalf("signed out: %s", to)
	}
	e.client().expect(404, "POST", "/v1/oauth2/requests/"+id+"/silent-failure", nil) // single use
	// An interactive request can't be cancelled this way.
	interactive := o.authorize(t, url.Values{"code_challenge": {newPKCE().challenge}, "code_challenge_method": {"S256"}})
	e.client().expect(404, "POST", "/v1/oauth2/requests/"+interactive.Query().Get("og_token")+"/silent-failure", nil)
	o.user.expect(200, "GET", "/v1/oauth2/requests/"+interactive.Query().Get("og_token"), nil)
}
