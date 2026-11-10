package e2e

import (
	"testing"
)

func TestConcurrentSessionLimits(t *testing.T) {
	e := newEnv(t)
	admin := e.adminClient()
	appID := e.newApp("native")
	email := e.client().register(appID)

	// Evict the oldest (the default policy).
	app := admin.expect(200, "PATCH", "/v1/admin/apps/"+appID.String(), map[string]any{"max_sessions": 2}).json(t)
	if app["max_sessions"] != float64(2) || app["session_limit_policy"] != "evict_oldest" {
		t.Fatalf("app: %v", app)
	}
	first, second, third := e.client(), e.client(), e.client()
	first.signIn(appID, email, goodPass)
	second.signIn(appID, email, goodPass)
	third.signIn(appID, email, goodPass)
	first.expect(401, "GET", "/v1/me", nil)
	second.expect(200, "GET", "/v1/me", nil)
	third.expect(200, "GET", "/v1/me", nil)
	if n := len(third.expect(200, "GET", "/v1/me/sessions", nil).json(t)["data"].([]any)); n != 2 {
		t.Fatalf("live sessions: %d", n)
	}

	// Deny: the extra sign-in is refused and nobody is signed out.
	admin.expect(200, "PATCH", "/v1/admin/apps/"+appID.String(), map[string]any{"session_limit_policy": "deny"})
	if res := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": goodPass}); res.status != 409 ||
		res.code(t) != "session_limit_reached" {
		t.Fatalf("deny: %d %s", res.status, res.body)
	}
	second.expect(200, "GET", "/v1/me", nil)
	third.expect(200, "GET", "/v1/me", nil)
	// Signing out a device makes room.
	second.expect(204, "POST", "/v1/signout", nil)
	e.client().signIn(appID, email, goodPass)

	// null removes the limit; validation refuses nonsense.
	if app := admin.expect(200, "PATCH", "/v1/admin/apps/"+appID.String(), map[string]any{"max_sessions": nil}).json(t); app["max_sessions"] != nil {
		t.Fatalf("limit not removed: %v", app)
	}
	if res := admin.do("PATCH", "/v1/admin/apps/"+appID.String(), map[string]any{"max_sessions": 0}); res.status != 422 {
		t.Fatalf("max_sessions 0: %d", res.status)
	}
	if res := admin.do("PATCH", "/v1/admin/apps/"+appID.String(), map[string]any{"session_limit_policy": "lottery"}); res.status != 422 {
		t.Fatalf("bad policy: %d", res.status)
	}
}
