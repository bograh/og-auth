package e2e

import (
	"testing"

	"github.com/google/uuid"
)

func TestProjectWideSessionLimit(t *testing.T) {
	e := newEnv(t)
	op := e.operator()
	slug := projectSlug()
	newProject(t, op, slug)
	in := inProject(slug)
	newApp := func(name string) uuid.UUID {
		return uuid.MustParse(op.expect(201, "POST", "/v1/admin/apps", map[string]any{"name": name, "type": "native", "app_url": "https://x.example/"}, in).json(t)["id"].(string))
	}
	appA, appB := newApp("A"), newApp("B")
	email := uniqueEmail("limit")
	e.client().registerAs(appA, email, 0)

	view := op.expect(200, "PUT", "/v1/admin/project-settings", map[string]any{"max_sessions": 2}, in).json(t)
	if eff := view["effective"].(map[string]any); eff["max_sessions"] != float64(2) || eff["session_limit_policy"] != "evict_oldest" {
		t.Fatalf("effective: %v", eff)
	}
	// The limit counts sessions in every app: the third sign-in, in
	// either app, ends the oldest.
	first, second, third := e.client(), e.client(), e.client()
	first.signIn(appA, email, goodPass)
	second.signIn(appB, email, goodPass)
	third.signIn(appA, email, goodPass)
	first.expect(401, "GET", "/v1/me", nil)
	second.expect(200, "GET", "/v1/me", nil)
	third.expect(200, "GET", "/v1/me", nil)

	// deny refuses the next one without signing anybody out.
	op.expect(200, "PUT", "/v1/admin/project-settings", map[string]any{"max_sessions": 2, "session_limit_policy": "deny"}, in)
	if res := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appB, "email": email, "password": goodPass}); res.status != 409 ||
		res.code(t) != "session_limit_reached" {
		t.Fatalf("deny: %d %s", res.status, res.body)
	}
	second.expect(200, "GET", "/v1/me", nil)
	third.expect(200, "GET", "/v1/me", nil)

	for _, body := range []map[string]any{{"max_sessions": 0}, {"session_limit_policy": "lottery"}} {
		if res := op.do("PUT", "/v1/admin/project-settings", body, in); res.status != 422 {
			t.Fatalf("%v: %d", body, res.status)
		}
	}
	// Removing the override lifts the limit.
	op.expect(200, "PUT", "/v1/admin/project-settings", map[string]any{}, in)
	e.client().signIn(appB, email, goodPass)
}
