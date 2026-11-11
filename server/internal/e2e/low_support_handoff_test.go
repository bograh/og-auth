package e2e

import (
	"net/url"
	"strings"
	"testing"
)

func TestSupportHandoffOpensBrowserApp(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("spa", spaOrigin)
	op := e.operator()
	user := e.browser()
	email := user.register(appID)
	user.signIn(appID, email, goodPass)
	userID := user.expect(200, "GET", "/v1/me", nil).json(t)["id"].(string)
	path := "/v1/admin/users/" + userID + "/impersonate"

	// Only a registered redirect URI, and only for browser apps.
	if res := op.do("POST", path, map[string]any{"app_id": appID, "reason": "T-1", "redirect_uri": "https://evil.example/cb"}); res.status != 422 {
		t.Fatalf("unregistered redirect: %d %s", res.status, res.body)
	}
	native := e.newApp("native")
	if res := op.do("POST", path, map[string]any{"app_id": native, "reason": "T-1", "redirect_uri": "https://app.example.com/callback"}); res.status != 422 {
		t.Fatalf("native app handoff: %d %s", res.status, res.body)
	}
	// Without a redirect URI there is no handoff link.
	if imp := op.expect(200, "POST", path, map[string]any{"app_id": appID, "reason": "T-1"}).json(t); imp["handoff_url"] != nil {
		t.Fatalf("handoff without a redirect URI: %v", imp["handoff_url"])
	}

	imp := op.expect(200, "POST", path, map[string]any{"app_id": appID, "reason": "Ticket #77", "minutes": 5,
		"redirect_uri": "https://app.example.com/callback"}).json(t)
	link, err := url.Parse(imp["handoff_url"].(string))
	if err != nil || link.Path != "/v1/support/handoff" || link.Query().Get("token") == "" {
		t.Fatalf("handoff url: %v", imp["handoff_url"])
	}
	handoff := link.Path + "?" + link.RawQuery

	// A private window: a fresh browser with no cookies.
	support := e.browser()
	res := support.do("GET", handoff, nil, noAuth())
	if res.status != 303 || res.header.Get("Location") != "https://app.example.com/callback?og_action=signed_in" {
		t.Fatalf("redeem: %d %s %s", res.status, res.header.Get("Location"), res.body)
	}
	if res.header.Get("Cache-Control") != "no-store" || !strings.Contains(res.header.Get("Set-Cookie"), "HttpOnly") {
		t.Fatalf("redeem headers: %v", res.header)
	}
	support.csrf = support.expect(200, "GET", "/v1/csrf", nil).json(t)["csrf_token"].(string)
	support.adopt(support.expect(200, "POST", "/v1/token/refresh", nil, noAuth()))
	cl := support.claims()
	if cl["sub"] != userID || cl["act"] == nil {
		t.Fatalf("support claims: %v", cl)
	}
	if res := support.do("POST", "/v1/me/password", map[string]any{"current_password": goodPass, "new_password": "hijacked-password-1"}); res.status != 403 {
		t.Fatalf("password change in a support session: %d", res.status)
	}

	// Single use.
	if res := e.browser().do("GET", handoff, nil, noAuth()); res.status != 400 {
		t.Fatalf("second redeem: %d", res.status)
	}
	// A revoked support session can't be opened, even with a fresh link.
	imp = op.expect(200, "POST", path, map[string]any{"app_id": appID, "reason": "Ticket #78", "redirect_uri": "https://app.example.com/callback"}).json(t)
	op.expect(204, "DELETE", "/v1/admin/sessions/"+imp["session_id"].(string), nil)
	link, _ = url.Parse(imp["handoff_url"].(string))
	if res := e.browser().do("GET", link.Path+"?"+link.RawQuery, nil, noAuth()); res.status != 400 {
		t.Fatalf("revoked session handoff: %d", res.status)
	}
	if res := e.browser().do("GET", "/v1/support/handoff?token=nope", nil, noAuth()); res.status != 400 {
		t.Fatalf("unknown token: %d", res.status)
	}
}
