package e2e

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
)

func TestHookOverridesRetryAndCache(t *testing.T) {
	e := newEnv(t)
	op := e.operator()
	slug := projectSlug()
	newProject(t, op, slug)
	in := inProject(slug)
	newApp := func(name string) uuid.UUID {
		return uuid.MustParse(op.expect(201, "POST", "/v1/admin/apps", map[string]any{"name": name, "type": "native", "app_url": "https://x.example/"}, in).json(t)["id"].(string))
	}
	appA, appB := newApp("A"), newApp("B")
	register := func(app uuid.UUID) (string, *client) {
		c := e.client()
		email := uniqueEmail("hooks")
		c.registerAs(app, email, 0)
		return email, c
	}

	project := newHookServer(t)
	project.set(func(map[string]any) any { return map[string]any{"claims": map[string]any{"from": "project"}} }, 0)
	project.secret = op.expect(200, "PUT", "/v1/admin/hooks/pre_token", map[string]any{"url": project.srv.URL}, in).json(t)["secret"].(string)

	// App A has its own hook, which fails once (a 503) before answering.
	var calls atomic.Int32
	own := newHookServer(t)
	own.set(func(map[string]any) any { return map[string]any{"claims": map[string]any{"from": "app"}} }, 0)
	flaky := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		own.srv.Config.Handler.ServeHTTP(w, r)
	})
	front := newHookServer(t)
	front.srv.Config.Handler = flaky
	created := op.expect(200, "PUT", "/v1/admin/hooks/pre_token?app_id="+appA.String(), map[string]any{"url": front.srv.URL, "cache_seconds": 60}, in).json(t)
	own.secret = created["secret"].(string)
	if h := created["hook"].(map[string]any); h["app_id"] != appA.String() || h["cache_seconds"] != float64(60) {
		t.Fatalf("app hook: %v", h)
	}
	if res := op.do("PUT", "/v1/admin/hooks/pre_sign_up", map[string]any{"url": project.srv.URL, "cache_seconds": 30}, in); res.status != 422 {
		t.Fatalf("cache on pre_sign_up: %d", res.status)
	}
	if hooks := op.expect(200, "GET", "/v1/admin/hooks", nil, in).json(t)["data"].([]any); len(hooks) != 2 {
		t.Fatalf("hooks: %v", hooks)
	}

	emailA, a := register(appA)
	a.signIn(appA, emailA, goodPass)
	if a.claims()["from"] != "app" {
		t.Fatalf("app A claims (after one retry): %v", a.claims())
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("app hook calls: %d (want a failure and a retry)", n)
	}
	emailB, b := register(appB)
	b.signIn(appB, emailB, goodPass)
	if b.claims()["from"] != "project" {
		t.Fatalf("app B claims: %v", b.claims())
	}

	// Refreshes reuse app A's cached answer.
	for range 3 {
		a.adopt(a.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": a.refresh}, noAuth()))
	}
	if n := calls.Load(); n != 2 || a.claims()["from"] != "app" {
		t.Fatalf("calls after refreshes: %d, claims %v", n, a.claims())
	}

	// Removing A's hook falls back to the project's.
	op.expect(204, "DELETE", "/v1/admin/hooks/pre_token?app_id="+appA.String(), nil, in)
	a2 := e.client()
	a2.signIn(appA, emailA, goodPass)
	if a2.claims()["from"] != "project" {
		t.Fatalf("after removing the override: %v", a2.claims())
	}
	if own.badSigs != 0 || project.badSigs != 0 {
		t.Fatalf("bad signatures: %d %d", own.badSigs, project.badSigs)
	}
}
