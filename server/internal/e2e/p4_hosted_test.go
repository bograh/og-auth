package e2e

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestHostedPagesAsPortal(t *testing.T) {
	e := newEnv(t)
	op := e.operator()

	st := op.expect(200, "PUT", "/v1/admin/oidc", map[string]any{"hosted": true}).json(t)
	portal, _ := st["portal_app_id"].(string)
	if st["hosted"] != true || st["hosted_url"] != "http://auth.test/hosted/?app="+portal {
		t.Fatalf("settings: %v", st)
	}
	// Turning it on again reuses the same app.
	if again := op.expect(200, "PUT", "/v1/admin/oidc", map[string]any{"hosted": true}).json(t); again["portal_app_id"] != portal {
		t.Fatalf("a second hosted app was created: %v", again)
	}
	if got := op.expect(200, "GET", "/v1/admin/oidc", nil).json(t); got["hosted"] != true {
		t.Fatalf("GET settings: %v", got)
	}

	// A relying party's authorization request lands on the hosted pages.
	rp := op.expect(201, "POST", "/v1/admin/apps", map[string]any{"name": "Forum", "type": "oidc", "redirect_uris": []string{rpRedirect}}).json(t)
	p := newPKCE()
	q := url.Values{"client_id": {rp["id"].(string)}, "redirect_uri": {rpRedirect}, "response_type": {"code"}, "scope": {"openid email"},
		"state": {"s"}, "code_challenge": {p.challenge}, "code_challenge_method": {"S256"}}
	res := e.client().do("GET", "/oauth2/authorize?"+q.Encode(), nil)
	loc, _ := url.Parse(res.header.Get("Location"))
	if res.status != http.StatusFound || loc.Path != "/hosted/" || loc.Query().Get("app") != portal || loc.Query().Get("og_action") != "authorize" {
		t.Fatalf("authorize: %d %s", res.status, loc)
	}

	// Emailed links for the hosted app open the hosted pages too.
	c := e.client()
	email := uniqueEmail("hosted")
	c.expect(202, "POST", "/v1/signup", map[string]any{"app_id": portal, "email": email, "password": goodPass})
	msg := e.waitMail(email, "Confirm your email", 0)
	if !strings.Contains(msg.Text, "http://auth.test/hosted/?app="+portal+"&og_action=verify_email") {
		t.Fatalf("confirmation link does not open the hosted pages:\n%s", msg.Text)
	}

	// The pages themselves are served from /hosted/ with a strict CSP.
	page := e.client().do("GET", "/hosted/", nil)
	if csp := page.header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("hosted pages CSP: %q", csp)
	}
}
