package e2e

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/service"
)

// registerAs signs up email in appID's project and verifies it. nth is how
// many confirmation emails that address has already received (from other
// projects).
func (c *client) registerAs(appID uuid.UUID, email string, nth int) {
	c.t.Helper()
	c.expect(202, "POST", "/v1/signup", map[string]any{"app_id": appID, "email": email, "password": goodPass})
	token := c.e.mailToken(email, "Confirm your email", nth)
	c.expect(204, "POST", "/v1/email/verify", map[string]any{"token": token})
}

// newProject creates a project through the Admin API as op and returns its ID.
func newProject(t *testing.T, op *client, slug string) uuid.UUID {
	t.Helper()
	p := op.expect(201, "POST", "/v1/admin/projects", map[string]any{"slug": slug, "name": "Project " + slug}).json(t)
	return uuid.MustParse(p["id"].(string))
}

func projectSlug() string { return "p-" + strings.ReplaceAll(uuid.NewString()[:13], "-", "") }

// inProject sends the Og-Auth-Project header.
func inProject(ref string) reqOpt { return withHeader(service.ProjectHeader, ref) }

func TestProjectsIsolateEverything(t *testing.T) {
	e := newEnv(t)
	op := e.operator()

	slug := projectSlug()
	projectB := newProject(t, op, slug)
	appA := e.newApp("native")
	appB := uuid.MustParse(op.expect(201, "POST", "/v1/admin/apps",
		map[string]any{"name": "B app", "type": "native", "app_url": "https://b.example.com/"}, inProject(slug)).json(t)["id"].(string))

	// A project-B key, minted by the operator inside B.
	keyB := op.expect(201, "POST", "/v1/admin/api-keys", map[string]any{
		"name": "b", "scopes": []string{"users:read", "users:write", "sessions:read", "sessions:write", "apps:read",
			"revocations:read", "tokens:introspect", "webhooks:read", "webhooks:write", "audit:read"},
	}, inProject(projectB.String())).json(t)["key"].(string)
	adminB := e.client()
	adminB.access = keyB
	adminA := e.adminClient()

	// The same address is two unrelated accounts, one per project.
	email := uniqueEmail("both")
	ua, ub := e.client(), e.client()
	ua.registerAs(appA, email, 0)
	ub.registerAs(appB, email, 1)
	ua.signIn(appA, email, goodPass)
	ub.signIn(appB, email, goodPass)
	idA := ua.expect(200, "GET", "/v1/me", nil).json(t)["id"]
	idB := ub.expect(200, "GET", "/v1/me", nil).json(t)["id"]
	if idA == idB {
		t.Fatal("one account shared by two projects")
	}
	if ua.claims()["pid"] != service.DefaultProjectID.String() || ub.claims()["pid"] != projectB.String() {
		t.Fatalf("pid claims: %v / %v", ua.claims()["pid"], ub.claims()["pid"])
	}

	// An API key sees only its own project.
	adminB.expect(404, "GET", "/v1/admin/users/"+idA.(string), nil)
	adminB.expect(200, "GET", "/v1/admin/users/"+idB.(string), nil)
	adminA.expect(404, "GET", "/v1/admin/users/"+idB.(string), nil)
	users := adminB.expect(200, "GET", "/v1/admin/users", nil).json(t)["data"].([]any)
	if len(users) != 1 || users[0].(map[string]any)["id"] != idB {
		t.Fatalf("project B lists %v", users)
	}
	adminB.expect(404, "GET", "/v1/admin/apps/"+appA.String(), nil)
	if res := adminB.do("GET", "/v1/admin/users", nil, inProject("default")); res.status != 403 || res.code(t) != "project_forbidden" {
		t.Fatalf("switching projects with a project key: %d %s", res.status, res.body)
	}
	// Instance-wide scopes stay in the default project.
	if res := adminB.do("POST", "/v1/admin/api-keys", map[string]any{"name": "x", "scopes": []string{"signing_keys:rotate"}}); res.status != 403 && res.status != 422 {
		t.Fatalf("project key minted an instance scope: %d", res.status)
	}
	if res := op.do("POST", "/v1/admin/api-keys", map[string]any{"name": "x", "scopes": []string{"projects:manage"}}, inProject(slug)); res.status != 422 {
		t.Fatalf("projects:manage outside the default project: %d %s", res.status, res.body)
	}

	// Sessions and tokens: another project's are not found or inactive.
	sidA := ua.claims()["sid"].(string)
	adminB.expect(404, "DELETE", "/v1/admin/sessions/"+sidA, nil)
	ua.expect(200, "GET", "/v1/me", nil) // still signed in
	intro := adminB.expect(200, "POST", "/v1/admin/introspect", map[string]any{"token": ua.access}).json(t)
	if intro["active"] != false {
		t.Fatalf("project B introspected project A's token: %v", intro)
	}
	if res := adminB.do("POST", "/v1/admin/sessions/revoke", map[string]any{"app_id": appA}); res.status != 404 {
		t.Fatalf("bulk revoke of another project's app: %d", res.status)
	}

	// A user token never opens the Admin API, even for project B's users.
	if res := ub.do("GET", "/v1/admin/users", nil); res.status != 403 {
		t.Fatalf("end user on the admin API: %d", res.status)
	}

	// Webhooks only hear their own project.
	recB := newReceiver(t)
	adminB.expect(201, "POST", "/v1/admin/webhooks", map[string]any{"url": recB.srv.URL, "event_types": []string{"user.created"}})
	e.client().register(appA)
	other := uniqueEmail("b2")
	e.client().registerAs(appB, other, 0)
	d := recB.waitFor(t, "user.created", 10*time.Second, nil)
	if d.event["data"].(map[string]any)["user"].(map[string]any)["email"] != other {
		t.Fatalf("project B's webhook got %v", d.event)
	}
	e.settle()
	recB.mu.Lock()
	for _, got := range recB.got {
		if got.event["data"].(map[string]any)["user"].(map[string]any)["email"] != other {
			t.Errorf("project B's webhook received another project's event: %v", got.event)
		}
	}
	recB.mu.Unlock()

	// Revocation feeds are per project.
	ua2 := e.client()
	ua2.signIn(appA, email, goodPass)
	ua2.expect(204, "POST", "/v1/signout", nil)
	snapB := adminB.expect(200, "GET", "/v1/revocations", nil).json(t)
	for _, raw := range snapB["sessions"].([]any) {
		if raw.(map[string]any)["sid"] == ua2.claims()["sid"] {
			t.Fatal("project B's revocation feed lists project A's session")
		}
	}

	// The project kill switch signs out project B only.
	adminB.expect(200, "POST", "/v1/admin/sessions/revoke", map[string]any{"all": true})
	time.Sleep(1100 * time.Millisecond) // tokens have one-second iat
	ub.expect(401, "GET", "/v1/me", nil)
	ua.expect(200, "GET", "/v1/me", nil)
	snapB = adminB.expect(200, "GET", "/v1/revocations", nil).json(t)
	if snapB["global_valid_after"] == nil {
		t.Fatal("project B's snapshot lacks its kill switch")
	}
	// A third, untouched project (other tests use the default project's
	// kill switch) shows B's kill switch did not spread.
	slugC := projectSlug()
	newProject(t, op, slugC)
	keyC := op.expect(201, "POST", "/v1/admin/api-keys", map[string]any{"name": "c", "scopes": []string{"revocations:read"}},
		inProject(slugC)).json(t)["key"].(string)
	adminC := e.client()
	adminC.access = keyC
	if snapC := adminC.expect(200, "GET", "/v1/revocations", nil).json(t); snapC["global_valid_after"] != nil {
		t.Fatalf("project B's kill switch reached project C: %v", snapC["global_valid_after"])
	}
	// Only owners may sign out every project at once.
	if res := adminA.do("POST", "/v1/admin/sessions/revoke", map[string]any{"instance": true}); res.status != 403 {
		t.Fatalf("API key used the instance kill switch: %d", res.status)
	}

	// A passkey, magic link or invitation from one project never works in another.
	ub.signIn(appB, email, goodPass)
	link := ub.do("POST", "/v1/signin/magic-link", map[string]any{"app_id": appB, "email": email})
	if link.status != 202 {
		t.Fatalf("magic link request: %d", link.status)
	}
	token := e.mailToken(email, "sign-in link", 0)
	if res := e.client().do("POST", "/v1/signin/magic-link/verify", map[string]any{"app_id": appA, "token": token}); res.status == 200 {
		t.Fatal("project B's magic link signed in to project A")
	}
}

func TestProjectManagement(t *testing.T) {
	e := newEnv(t)
	op := e.operator()

	// Validation and uniqueness.
	if res := op.do("POST", "/v1/admin/projects", map[string]any{"slug": "Not Valid", "name": "x"}); res.status != 422 {
		t.Fatalf("bad slug: %d", res.status)
	}
	slug := projectSlug()
	id := newProject(t, op, slug)
	if res := op.do("POST", "/v1/admin/projects", map[string]any{"slug": slug, "name": "dup"}); res.status != 422 {
		t.Fatalf("duplicate slug: %d", res.status)
	}
	renamed := op.expect(200, "PATCH", "/v1/admin/projects/"+id.String(), map[string]any{"name": "Renamed"}).json(t)
	if renamed["name"] != "Renamed" || renamed["slug"] != slug {
		t.Fatalf("rename: %v", renamed)
	}
	me := op.expect(200, "GET", "/v1/admin/me", nil, inProject(slug)).json(t)
	if me["project"].(map[string]any)["id"] != id.String() || me["can_manage_projects"] != true {
		t.Fatalf("whoami in project: %v", me)
	}
	if res := op.do("GET", "/v1/admin/users", nil, inProject("no-such-project")); res.status != 404 {
		t.Fatalf("unknown project header: %d", res.status)
	}

	// Who may manage projects.
	limited := e.client()
	limited.access = e.apiKey("users:read")
	if res := limited.do("POST", "/v1/admin/projects", map[string]any{"slug": projectSlug(), "name": "x"}); res.status != 403 {
		t.Fatalf("key without projects:manage created a project: %d", res.status)
	}
	list := limited.expect(200, "GET", "/v1/admin/projects", nil).json(t)["data"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["id"] != service.DefaultProjectID.String() {
		t.Fatalf("a project key sees %v", list)
	}
	// With projects:manage, a default-project key can create projects and act in them.
	manager := e.client()
	manager.access = e.apiKey(service.ScopeProjectsManage, service.ScopeAppsWrite)
	other := projectSlug()
	manager.expect(201, "POST", "/v1/admin/projects", map[string]any{"slug": other, "name": "Managed"})
	manager.expect(201, "POST", "/v1/admin/apps", map[string]any{"name": "In managed", "type": "native"}, inProject(other))

	// Deleting a project signs its users out and removes everything.
	appID := uuid.MustParse(op.expect(201, "POST", "/v1/admin/apps", map[string]any{"name": "doomed", "type": "native", "app_url": "https://d.example.com/"},
		inProject(slug)).json(t)["id"].(string))
	u := e.client()
	email := uniqueEmail("doomed")
	u.registerAs(appID, email, 0)
	u.signIn(appID, email, goodPass)
	u.expect(200, "GET", "/v1/me", nil)
	if res := op.do("DELETE", "/v1/admin/projects/"+id.String(), nil); res.status != http.StatusNoContent {
		t.Fatalf("delete project: %d %s\n%s", res.status, res.body, e.logs.String())
	}
	u.expect(401, "GET", "/v1/me", nil)
	if res := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": goodPass}); res.status == 200 {
		t.Fatal("signed in to a deleted project")
	}
	op.expect(404, "DELETE", "/v1/admin/projects/"+id.String(), nil)
	if res := op.do("DELETE", "/v1/admin/projects/"+service.DefaultProjectID.String(), nil); res.status != 409 {
		t.Fatalf("deleting the default project: %d", res.status)
	}

	// Project changes are instance-level audit events.
	events := op.expect(200, "GET", "/v1/admin/audit-events?instance=true&action=project.deleted", nil).json(t)["data"].([]any)
	if len(events) == 0 {
		t.Fatal("project deletion not in the instance audit log")
	}
	if res := limited.do("GET", "/v1/admin/audit-events?instance=true", nil); res.status != 403 {
		t.Fatalf("project key read the instance audit log: %d", res.status)
	}
}
