package e2e

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/service"
)

// customer is a developer who signed up in hosted mode, made a workspace,
// built a production app on it and has users signed in.
type customer struct {
	dev       *client
	devEmail  string
	workspace map[string]any
	app       uuid.UUID
	users     []*client
}

func (e *env) customer(name string, users int) customer {
	e.t.Helper()
	dev, email := e.developer()
	ws := dev.expect(201, "POST", "/v1/me/workspaces", map[string]any{"name": name}).json(e.t)
	dev.enrollTOTP()
	app := dev.expect(201, "POST", "/v1/admin/apps", map[string]any{"name": name, "type": "native", "app_url": "https://shop.example.com/"}).json(e.t)
	c := customer{dev: dev, devEmail: email, workspace: ws, app: uuid.MustParse(app["id"].(string))}
	for range users {
		u := e.client()
		email := u.register(c.app)
		u.signIn(c.app, email, goodPass)
		c.users = append(c.users, u)
	}
	e.settle() // sign-ins mark users active
	return c
}

func (c customer) id() string   { return c.workspace["id"].(string) }
func (c customer) slug() string { return c.workspace["slug"].(string) }

// operatorAs creates an operator with role, signed in with MFA.
func (e *env) operatorAs(owner *client, role string) (*client, string) {
	e.t.Helper()
	email := uniqueEmail("op-" + role)
	if _, err := e.svc.CreateAdmin(context.Background(), email, goodPass); err != nil {
		e.t.Fatal(err)
	}
	c := e.client()
	c.signIn(service.DashboardAppID, email, goodPass)
	c.enrollTOTP()
	id := c.expect(200, "GET", "/v1/me", nil).json(e.t)["id"].(string)
	owner.expect(204, "PUT", "/v1/admin/operators/"+id, map[string]any{"role": role})
	return c, id
}

func TestPlatformConsoleAccess(t *testing.T) {
	e := newEnv(t, saasOn)
	owner := e.operator()
	acme := e.customer("Access Co", 0)

	admin, _ := e.operatorAs(owner, "admin")
	viewer, _ := e.operatorAs(owner, "viewer")
	restricted, restrictedID := e.operatorAs(owner, "admin")
	slug := projectSlug()
	newProject(t, owner, slug)
	owner.expect(204, "PUT", "/v1/admin/operators/"+restrictedID+"/projects", map[string]any{"projects": []string{slug}})

	ws := "/v1/admin/workspaces/" + acme.id()
	type call struct{ method, path string }
	calls := []call{
		{"GET", "/v1/admin/platform/overview"},
		{"GET", "/v1/admin/platform/accounts?q=a"},
		{"GET", "/v1/admin/workspaces"},
		{"GET", ws},
		{"PATCH", ws},
		{"POST", ws + "/suspend"},
		{"POST", ws + "/unsuspend"},
		{"DELETE", ws + "?confirm=" + acme.slug()},
	}
	body := func(c call) any {
		switch {
		case c.method == "PATCH":
			return map[string]any{"plan": "pro"}
		case strings.HasSuffix(c.path, "/suspend"):
			return map[string]any{"reason": "testing"}
		}
		return nil
	}
	// Workspace members, operators limited to projects and viewers: denied.
	for name, c := range map[string]*client{"workspace owner": acme.dev, "restricted operator": restricted, "viewer": viewer} {
		for _, k := range calls {
			if res := c.do(k.method, k.path, body(k)); res.status != 403 {
				t.Errorf("%s: %s %s = %d %s", name, k.method, k.path, res.status, res.body)
			}
		}
	}
	// Deployment admins use everything but delete.
	admin.expect(200, "GET", "/v1/admin/platform/overview", nil)
	admin.expect(200, "GET", ws, nil)
	admin.expect(200, "POST", ws+"/suspend", map[string]any{"reason": "testing"})
	admin.expect(200, "POST", ws+"/unsuspend", nil)
	if res := admin.do("DELETE", ws+"?confirm="+acme.slug(), nil); res.status != 403 || res.code(t) != "owner_required" {
		t.Fatalf("admin deleting a workspace: %d %s", res.status, res.body)
	}
	owner.expect(200, "GET", ws, nil)
}

func TestPlatformOverviewSearchAndDetail(t *testing.T) {
	e := newEnv(t, saasOn)
	op := e.operator()
	before := op.expect(200, "GET", "/v1/admin/platform/overview", nil).json(t)

	big := e.customer("Overview Big", 3)
	small := e.customer("Overview Small", 1)
	op.expect(200, "PATCH", "/v1/admin/workspaces/"+small.id(), map[string]any{"plan": "pro"})

	after := op.expect(200, "GET", "/v1/admin/platform/overview", nil).json(t)
	delta := func(path ...string) float64 {
		get := func(m map[string]any) float64 {
			for _, k := range path[:len(path)-1] {
				m = m[k].(map[string]any)
			}
			return m[path[len(path)-1]].(float64)
		}
		return get(after) - get(before)
	}
	if d := delta("workspaces"); d != 2 {
		t.Errorf("workspaces grew by %v", d)
	}
	if d := delta("by_plan", "free"); d != 1 {
		t.Errorf("free grew by %v", d)
	}
	if d := delta("by_plan", "pro"); d != 1 {
		t.Errorf("pro grew by %v", d)
	}
	if d := delta("accounts"); d != 2 {
		t.Errorf("dashboard accounts grew by %v", d)
	}
	if d := delta("monthly_active_users"); d != 4 {
		t.Errorf("monthly active users grew by %v", d)
	}
	days := after["new_workspaces"].([]any)
	if len(days) != 30 {
		t.Fatalf("%d days", len(days))
	}
	beforeDays := before["new_workspaces"].([]any)
	today, todayBefore := days[29].(map[string]any), beforeDays[29].(map[string]any)
	if today["day"] == todayBefore["day"] && today["count"].(float64)-todayBefore["count"].(float64) != 2 {
		t.Errorf("today's new workspaces: %v then %v", todayBefore, today)
	}
	var top map[string]any
	for _, w := range after["top_workspaces"].([]any) {
		if w.(map[string]any)["id"] == big.id() {
			top = w.(map[string]any)
		}
	}
	if top == nil || top["monthly_active_users"] != float64(3) {
		t.Fatalf("top workspaces: %v", after["top_workspaces"])
	}

	// Search by name, slug or a member's email; filter on suspension.
	find := func(query string) []string {
		var out []string
		for _, w := range op.expect(200, "GET", "/v1/admin/workspaces?"+query, nil).json(t)["data"].([]any) {
			out = append(out, w.(map[string]any)["id"].(string))
		}
		return out
	}
	if got := find("q=overview+big"); len(got) != 1 || got[0] != big.id() {
		t.Errorf("by name: %v", got)
	}
	if got := find("q=" + small.slug()); len(got) != 1 || got[0] != small.id() {
		t.Errorf("by slug: %v", got)
	}
	if got := find("q=" + url.QueryEscape(strings.ToUpper(small.devEmail))); len(got) != 1 || got[0] != small.id() {
		t.Errorf("by member email: %v", got)
	}
	if got := find("q=no-such-workspace-anywhere"); len(got) != 0 {
		t.Errorf("no match: %v", got)
	}

	// Detail: members, projects with both environments, usage, limits.
	d := op.expect(200, "GET", "/v1/admin/workspaces/"+big.id(), nil).json(t)
	if w := d["workspace"].(map[string]any); w["slug"] != big.slug() || w["suspended_at"] != nil {
		t.Errorf("workspace: %v", w)
	}
	if m := d["members"].([]any); len(m) != 1 || m[0].(map[string]any)["role"] != "owner" || m[0].(map[string]any)["email"] != big.devEmail {
		t.Errorf("members: %v", m)
	}
	projects := d["projects"].([]any)
	if len(projects) != 1 {
		t.Fatalf("projects: %v", projects)
	}
	p := projects[0].(map[string]any)
	if p["production"].(map[string]any)["users"] != float64(3) || p["development"].(map[string]any)["users"] != float64(0) || p["monthly_active_users"] != float64(3) {
		t.Errorf("project: %v", p)
	}
	if u := d["usage"].(map[string]any); u["monthly_active_users"] != float64(3) || u["projects"] != float64(1) || u["members"] != float64(1) {
		t.Errorf("usage: %v", u)
	}
	if pl := d["plan"].(map[string]any); pl["name"] != "free" || pl["monthly_active_users"] != float64(10_000) {
		t.Errorf("plan: %v", pl)
	}
	if res := op.do("GET", "/v1/admin/workspaces/"+uuid.NewString(), nil); res.status != 404 {
		t.Errorf("unknown workspace: %d", res.status)
	}

	// Accounts: by email prefix, with workspaces; operators marked; no secrets.
	res := op.expect(200, "GET", "/v1/admin/platform/accounts?q="+url.QueryEscape(big.devEmail[:len(big.devEmail)-3]), nil)
	for _, secret := range []string{"password", "hash", "secret", "totp"} {
		if strings.Contains(strings.ToLower(string(res.body)), secret) {
			t.Errorf("account search mentions %q: %s", secret, res.body)
		}
	}
	accounts := res.json(t)["data"].([]any)
	if len(accounts) != 1 {
		t.Fatalf("accounts: %v", accounts)
	}
	acct := accounts[0].(map[string]any)
	ws := acct["workspaces"].([]any)
	if acct["email"] != big.devEmail || acct["operator_role"] != nil || len(ws) != 1 || ws[0].(map[string]any)["role"] != "owner" || ws[0].(map[string]any)["id"] != big.id() {
		t.Errorf("account: %v", acct)
	}
	opEmail := op.expect(200, "GET", "/v1/me", nil).json(t)["email"].(string)
	if a := op.expect(200, "GET", "/v1/admin/platform/accounts?q="+url.QueryEscape(opEmail), nil).json(t)["data"].([]any); len(a) != 1 || a[0].(map[string]any)["operator_role"] != "owner" {
		t.Errorf("operator account: %v", a)
	}
	// LIKE wildcards match literally.
	if a := op.expect(200, "GET", "/v1/admin/platform/accounts?q=%25", nil).json(t)["data"].([]any); len(a) != 0 {
		t.Errorf("%% matched %d accounts", len(a))
	}
	// End users of customer apps aren't dashboard accounts.
	userEmail := big.users[0].expect(200, "GET", "/v1/me", nil).json(t)["email"].(string)
	if a := op.expect(200, "GET", "/v1/admin/platform/accounts?q="+url.QueryEscape(userEmail), nil).json(t)["data"].([]any); len(a) != 0 {
		t.Errorf("an end user listed as an account: %v", a)
	}
}

func TestWorkspaceSuspension(t *testing.T) {
	e := newEnv(t, saasOn)
	op := e.operator()
	acme := e.customer("Suspended Co", 1)
	user := acme.users[0]
	userEmail := user.expect(200, "GET", "/v1/me", nil).json(t)["email"].(string)
	ws := "/v1/admin/workspaces/" + acme.id()

	if res := op.do("POST", ws+"/suspend", map[string]any{"reason": "  "}); res.status != 422 {
		t.Fatalf("suspending without a reason: %d", res.status)
	}
	if got := op.expect(200, "POST", ws+"/suspend", map[string]any{"reason": "Unpaid invoices"}).json(t); got["suspended_at"] == nil {
		t.Fatalf("suspended: %v", got)
	}

	// The console shows it.
	d := op.expect(200, "GET", ws, nil).json(t)["workspace"].(map[string]any)
	if d["suspended_at"] == nil || d["suspended_reason"] != "Unpaid invoices" {
		t.Fatalf("detail: %v", d)
	}
	suspended := op.expect(200, "GET", "/v1/admin/workspaces?suspended=true", nil).json(t)["data"].([]any)
	if !containsID(suspended, acme.id()) {
		t.Errorf("suspended filter misses it")
	}
	if containsID(op.expect(200, "GET", "/v1/admin/workspaces?suspended=false", nil).json(t)["data"].([]any), acme.id()) {
		t.Errorf("active filter lists it")
	}

	// Members lose the Admin API, but still see their workspace is suspended.
	for _, path := range []string{"/v1/admin/me", "/v1/admin/apps", "/v1/admin/workspace"} {
		if res := acme.dev.do("GET", path, nil); res.status != 403 || res.code(t) != "workspace_suspended" {
			t.Errorf("member %s: %d %s", path, res.status, res.body)
		}
	}
	mine := acme.dev.expect(200, "GET", "/v1/me/workspaces", nil).json(t)["data"].([]any)
	if len(mine) != 1 || mine[0].(map[string]any)["suspended_at"] == nil {
		t.Errorf("my workspaces: %v", mine)
	}

	// End users can't sign up, sign in, refresh or use their token.
	expectSuspended := func(what string, res response) {
		t.Helper()
		if res.status != 403 || res.code(t) != "project_suspended" {
			t.Errorf("%s: %d %s", what, res.status, res.body)
		}
	}
	refresh := user.refresh
	expectSuspended("refresh", user.do("POST", "/v1/token/refresh", map[string]any{"refresh_token": refresh}, noAuth()))
	expectSuspended("me", user.do("GET", "/v1/me", nil))
	expectSuspended("sign-in", e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": acme.app, "email": userEmail, "password": goodPass}))
	expectSuspended("sign-up", e.client().do("POST", "/v1/signup", map[string]any{"app_id": acme.app, "email": uniqueEmail("late"), "password": goodPass}))

	// Lifted, everything works again, the same refresh token included.
	if got := op.expect(200, "POST", ws+"/unsuspend", nil).json(t); got["suspended_at"] != nil {
		t.Fatalf("unsuspended: %v", got)
	}
	user.adopt(user.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": refresh}, noAuth()))
	user.expect(200, "GET", "/v1/me", nil)
	e.client().expect(200, "POST", "/v1/signin/password", map[string]any{"app_id": acme.app, "email": userEmail, "password": goodPass})
	acme.dev.expect(200, "GET", "/v1/admin/apps", nil)
	if d := op.expect(200, "GET", ws, nil).json(t)["workspace"].(map[string]any); d["suspended_reason"] != nil {
		t.Errorf("reason kept after lifting: %v", d)
	}
}

func TestSuspensionLandsMembersInAnActiveWorkspace(t *testing.T) {
	e := newEnv(t, saasOn)
	op := e.operator()
	dev, _ := e.developer()
	first := dev.expect(201, "POST", "/v1/me/workspaces", map[string]any{"name": "First"}).json(t)
	dev.expect(201, "POST", "/v1/me/workspaces", map[string]any{"name": "Second"})
	dev.enrollTOTP()
	op.expect(200, "POST", "/v1/admin/workspaces/"+first["id"].(string)+"/suspend", map[string]any{"reason": "abuse"})
	me := dev.expect(200, "GET", "/v1/admin/me", nil).json(t)
	if w := me["workspace"].(map[string]any); w["name"] != "Second" {
		t.Fatalf("landed in %v", w)
	}
}

func containsID(list []any, id string) bool {
	for _, x := range list {
		if x.(map[string]any)["id"] == id {
			return true
		}
	}
	return false
}

func TestPlatformDeleteWorkspace(t *testing.T) {
	e := newEnv(t, saasOn)
	op := e.operator()
	acme := e.customer("Doomed Co", 1)
	user := acme.users[0]
	ws := "/v1/admin/workspaces/" + acme.id()
	detail := op.expect(200, "GET", ws, nil).json(t)
	p := detail["projects"].([]any)[0].(map[string]any)
	prodID, devID := p["production"].(map[string]any)["id"].(string), p["development"].(map[string]any)["id"].(string)
	// Something to revoke in the development environment too.
	devApp := acme.dev.expect(201, "POST", "/v1/admin/apps", map[string]any{"name": "Dev", "type": "native", "app_url": "https://dev.example.com/"}, inProject(devID)).json(t)
	devUser := e.client()
	devUser.signIn(uuid.MustParse(devApp["id"].(string)), devUser.register(uuid.MustParse(devApp["id"].(string))), goodPass)

	if res := op.do("DELETE", ws+"?confirm=wrong", nil); res.status != 422 || res.code(t) != "confirmation_mismatch" {
		t.Fatalf("wrong confirmation: %d %s", res.status, res.body)
	}
	if res := op.do("DELETE", ws, nil); res.status != 400 && res.status != 422 {
		t.Fatalf("no confirmation: %d %s", res.status, res.body)
	}
	op.expect(200, "GET", ws, nil) // still there

	op.expect(204, "DELETE", ws+"?confirm="+acme.slug(), nil)
	if res := op.do("GET", ws, nil); res.status != 404 {
		t.Fatalf("after delete: %d", res.status)
	}
	if res := op.do("DELETE", ws+"?confirm="+acme.slug(), nil); res.status != 404 {
		t.Fatalf("deleting twice: %d", res.status)
	}
	for _, id := range []string{prodID, devID} {
		if res := op.do("GET", "/v1/admin/users", nil, inProject(id)); res.status != 404 {
			t.Errorf("project %s after delete: %d", id, res.status)
		}
	}
	// Sessions are gone: tokens and refresh tokens stop working.
	for name, c := range map[string]*client{"production": user, "development": devUser} {
		if res := c.do("GET", "/v1/me", nil); res.status != 401 {
			t.Errorf("%s access token after delete: %d", name, res.status)
		}
		if res := c.do("POST", "/v1/token/refresh", map[string]any{"refresh_token": c.refresh}, noAuth()); res.status != 401 && res.status != 400 {
			t.Errorf("%s refresh after delete: %d %s", name, res.status, res.body)
		}
	}
	// The developer's account stays, without a workspace.
	if mine := acme.dev.expect(200, "GET", "/v1/me/workspaces", nil).json(t)["data"].([]any); len(mine) != 0 {
		t.Errorf("workspaces after delete: %v", mine)
	}
	if res := acme.dev.do("GET", "/v1/admin/me", nil); res.status != 403 {
		t.Errorf("admin API after delete: %d", res.status)
	}
	// The deployment's audit log records it.
	e.settle()
	var found bool
	for _, ev := range op.expect(200, "GET", "/v1/admin/audit-events?instance=true&action=workspace.deleted&target_id="+acme.id(), nil).json(t)["data"].([]any) {
		m := ev.(map[string]any)
		if m["target_id"] == acme.id() {
			found = true
			if d := m["details"].(map[string]any); d["sessions_revoked"] != float64(2) || d["projects"] != float64(1) {
				t.Errorf("audit details: %v", d)
			}
		}
	}
	if !found {
		t.Error("no workspace.deleted audit event")
	}
}
