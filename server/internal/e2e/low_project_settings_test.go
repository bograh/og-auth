package e2e

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestProjectSettings(t *testing.T) {
	e := newEnv(t)
	op := e.operator()
	slug := projectSlug()
	newProject(t, op, slug)
	in := inProject(slug)
	app := uuid.MustParse(op.expect(201, "POST", "/v1/admin/apps",
		map[string]any{"name": "B app", "type": "native", "app_url": "https://b.example.com/"}, in).json(t)["id"].(string))

	view := op.expect(200, "GET", "/v1/admin/project-settings", nil, in).json(t)
	defaults := view["defaults"].(map[string]any)
	if defaults["password_min_length"] != float64(10) || len(view["overrides"].(map[string]any)) != 0 {
		t.Fatalf("fresh project: %v", view)
	}

	// Each setting is checked; unknown ones are refused.
	for name, body := range map[string]map[string]any{
		"short password":  {"password_min_length": 8},
		"long access ttl": {"access_ttl": 7200},
		"bad sender":      {"email_from": "not an address"},
		"foreign rp id":   {"webauthn_rp_id": "evil.example"},
		"unknown setting": {"rate_limit": 1000},
	} {
		if res := op.do("PUT", "/v1/admin/project-settings", body, in); res.status != 422 {
			t.Errorf("%s: %d %s", name, res.status, res.body)
		}
	}

	view = op.expect(200, "PUT", "/v1/admin/project-settings", map[string]any{
		"password_min_length": 16, "access_ttl": 120, "session_idle_ttl": 3600,
		"email_from": "Project B <hello@b.example.com>", "new_device_alerts": false,
	}, in).json(t)
	eff := view["effective"].(map[string]any)
	if eff["password_min_length"] != float64(16) || eff["access_ttl"] != float64(120) || eff["refresh_ttl"] != defaults["refresh_ttl"] {
		t.Fatalf("effective: %v", eff)
	}

	// The password policy applies in this project only.
	c := e.client()
	email := uniqueEmail("settings")
	if res := c.do("POST", "/v1/signup", map[string]any{"app_id": app, "email": email, "password": "twelve-chars"}); res.status != 422 {
		t.Fatalf("short password accepted: %d", res.status)
	}
	c.expect(202, "POST", "/v1/signup", map[string]any{"app_id": app, "email": email, "password": "sixteen-chars-ok!"})
	// The confirmation comes from the project's own address.
	if msg := e.waitMail(email, "Confirm your email", 0); msg.From != "Project B <hello@b.example.com>" {
		t.Fatalf("sender: %q", msg.From)
	}
	c.expect(204, "POST", "/v1/email/verify", map[string]any{"token": e.mailToken(email, "Confirm your email", 0)})
	tokens := c.signIn(app, email, "sixteen-chars-ok!").json(t)
	if ttl := tokens["expires_in"].(float64); ttl != 120 {
		t.Fatalf("access ttl: %v", ttl)
	}
	cl := c.claims()
	if exp, iat := cl["exp"].(float64), cl["iat"].(float64); time.Duration(exp-iat)*time.Second != 2*time.Minute {
		t.Fatalf("token lifetime: %v", exp-iat)
	}

	// The default project is untouched.
	d := e.client()
	other := uniqueEmail("default")
	d.expect(202, "POST", "/v1/signup", map[string]any{"app_id": e.newApp("native"), "email": other, "password": "twelve-chars"})
	if msg := e.waitMail(other, "Confirm your email", 0); msg.From != "" {
		t.Fatalf("default project sender overridden: %q", msg.From)
	}

	// Clearing the overrides restores the defaults.
	view = op.expect(200, "PUT", "/v1/admin/project-settings", map[string]any{}, in).json(t)
	if view["effective"].(map[string]any)["password_min_length"] != float64(10) {
		t.Fatalf("after clearing: %v", view["effective"])
	}
}
