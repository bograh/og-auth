package e2e

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/config"
	"github.com/og-auth/og-auth/server/internal/service"
)

func saasOn(c *config.Config) { c.SaaS.Enabled = true }

// developer signs up on the dashboard, as anyone can in hosted mode, and
// returns their client (signed in, no MFA yet) and email.
func (e *env) developer() (*client, string) {
	e.t.Helper()
	c := e.client()
	email := c.register(service.DashboardAppID)
	c.signIn(service.DashboardAppID, email, goodPass)
	return c, email
}

var inviteLink = regexp.MustCompile(`/dashboard/#/invite/([A-Za-z0-9_-]+)`)

func (e *env) inviteToken(to string) string {
	e.t.Helper()
	msg := e.waitMail(to, "invited to join", 0)
	m := inviteLink.FindStringSubmatch(msg.Text)
	if m == nil {
		e.t.Fatalf("no invite link in email:\n%s", msg.Text)
	}
	return m[1]
}

func scopesOf(t *testing.T, me map[string]any) []string {
	t.Helper()
	var out []string
	for _, s := range me["scopes"].([]any) {
		out = append(out, s.(string))
	}
	return out
}

func TestSelfServeIsOffByDefault(t *testing.T) {
	e := newEnv(t)
	if got := e.client().expect(200, "GET", "/v1/platform", nil).json(t)["self_serve"]; got != false {
		t.Fatalf("self_serve = %v", got)
	}
	dev, _ := e.developer()
	if res := dev.do("POST", "/v1/me/workspaces", map[string]any{"name": "Acme"}); res.status != 404 || res.code(t) != "self_serve_disabled" {
		t.Fatalf("create workspace with SaaS off: %d %s", res.status, res.body)
	}
	// A dashboard account is no operator: the Admin API stays shut.
	if res := dev.do("GET", "/v1/admin/me", nil); res.status != 403 {
		t.Fatalf("admin API for a plain account: %d", res.status)
	}
}

func TestWorkspaceSignUpAndIsolation(t *testing.T) {
	e := newEnv(t, saasOn)
	if got := e.client().expect(200, "GET", "/v1/platform", nil).json(t)["self_serve"]; got != true {
		t.Fatalf("self_serve = %v", got)
	}

	// Unique per run: the database outlives a test, and slugs are global.
	tag := strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	name, slug := "Acme Shop "+tag, "acme-shop-"+tag

	dev, _ := e.developer()
	if res := dev.do("GET", "/v1/admin/me", nil); res.status != 403 || res.code(t) == "mfa_required" {
		t.Fatalf("before a workspace: %d %s", res.status, res.body)
	}
	ws := dev.expect(201, "POST", "/v1/me/workspaces", map[string]any{"name": name}).json(t)
	if ws["role"] != "owner" || ws["plan"] != "free" || ws["slug"] != slug {
		t.Fatalf("workspace: %v", ws)
	}
	if mine := dev.expect(200, "GET", "/v1/me/workspaces", nil).json(t)["data"].([]any); len(mine) != 1 {
		t.Fatalf("my workspaces: %v", mine)
	}
	// Members, like operators, need two-step verification for the Admin API.
	if res := dev.do("GET", "/v1/admin/me", nil); res.status != 403 || res.code(t) != "mfa_required" {
		t.Fatalf("before MFA: %d %s", res.status, res.body)
	}
	dev.enrollTOTP()

	me := dev.expect(200, "GET", "/v1/admin/me", nil).json(t)
	if w := me["workspace"].(map[string]any); w["name"] != name || w["role"] != "owner" {
		t.Fatalf("me.workspace: %v", me["workspace"])
	}
	if p := me["project"].(map[string]any); p["slug"] != slug || p["environment"] != "production" {
		t.Fatalf("lands in the production environment: %v", p)
	}
	scopes := scopesOf(t, me)
	if !slices.Contains(scopes, "apps:write") {
		t.Fatalf("owner can't configure apps: %v", scopes)
	}
	for _, forbidden := range []string{"operators:write", "signing_keys:rotate", "projects:manage"} {
		if slices.Contains(scopes, forbidden) {
			t.Errorf("workspace owner holds deployment scope %s", forbidden)
		}
	}
	if me["can_manage_projects"] != false {
		t.Errorf("a workspace owner must not manage the deployment's projects")
	}

	// Both environments, linked.
	projects := dev.expect(200, "GET", "/v1/admin/projects", nil).json(t)["data"].([]any)
	if len(projects) != 2 {
		t.Fatalf("projects: %v", projects)
	}
	prod, devEnv := projects[0].(map[string]any), projects[1].(map[string]any)
	if prod["environment"] != "production" || devEnv["environment"] != "development" || devEnv["production_id"] != prod["id"] || devEnv["slug"] != slug+"-dev" {
		t.Fatalf("environments: %v / %v", prod, devEnv)
	}

	// Nothing outside the workspace: not the default project (operators,
	// the dashboard), not the deployment's switches.
	if res := dev.do("GET", "/v1/admin/users", nil, inProject("default")); res.status != 403 {
		t.Fatalf("default project from a workspace: %d", res.status)
	}
	if res := dev.do("GET", "/v1/admin/operators", nil); res.status != 403 {
		t.Fatalf("operators list: %d", res.status)
	}
	if res := dev.do("POST", "/v1/admin/sessions/revoke", map[string]any{"instance": true}); res.status != 403 {
		t.Fatalf("instance kill switch from a workspace owner: %d %s", res.status, res.body)
	}
	if res := dev.do("POST", "/v1/admin/signing-keys/rotate", nil); res.status != 403 {
		t.Fatalf("signing key rotation: %d", res.status)
	}
	if res := dev.do("GET", "/v1/admin/workspaces", nil); res.status != 403 {
		t.Fatalf("all workspaces from a member: %d", res.status)
	}

	// Another developer's workspace is invisible.
	other, _ := e.developer()
	other.expect(201, "POST", "/v1/me/workspaces", map[string]any{"name": name})
	other.enrollTOTP()
	theirs := other.expect(200, "GET", "/v1/admin/me", nil).json(t)["project"].(map[string]any)
	if theirs["slug"] != slug+"-2" {
		t.Fatalf("second workspace's project slug: %v", theirs["slug"])
	}
	if res := dev.do("GET", "/v1/admin/users", nil, inProject(theirs["id"].(string))); res.status != 403 {
		t.Fatalf("another workspace's project: %d", res.status)
	}
	if res := dev.do("DELETE", "/v1/admin/projects/"+theirs["id"].(string), nil); res.status != 403 {
		t.Fatalf("deleting another workspace's project: %d", res.status)
	}

	// The deployment's operators see every workspace and set plans.
	op := e.operator()
	all := op.expect(200, "GET", "/v1/admin/workspaces", nil).json(t)["data"].([]any)
	if len(all) < 2 {
		t.Fatalf("operator sees %d workspaces", len(all))
	}
}

func TestWorkspacePlanLimits(t *testing.T) {
	e := newEnv(t, saasOn)
	dev, _ := e.developer()
	ws := dev.expect(201, "POST", "/v1/me/workspaces", map[string]any{"name": "Limits"}).json(t)
	dev.enrollTOTP()

	// Projects: the free plan has two.
	second := dev.expect(201, "POST", "/v1/admin/projects", map[string]any{"name": "Second"}).json(t)
	if second["environment"] != "production" {
		t.Fatalf("new project: %v", second)
	}
	if res := dev.do("POST", "/v1/admin/projects", map[string]any{"name": "Third"}); res.status != 403 || res.code(t) != "plan_limit" {
		t.Fatalf("third project on free: %d %s", res.status, res.body)
	}
	usage := dev.expect(200, "GET", "/v1/admin/workspace", nil).json(t)
	if u := usage["usage"].(map[string]any); u["projects"] != float64(2) || u["members"] != float64(1) {
		t.Fatalf("usage: %v", usage)
	}
	// An operator moves the workspace to pro, with room for more.
	op := e.operator()
	op.expect(200, "PATCH", "/v1/admin/workspaces/"+ws["id"].(string), map[string]any{"plan": "pro"})
	dev.expect(201, "POST", "/v1/admin/projects", map[string]any{"name": "Third"})

	// A workspace keeps at least one project, and a development
	// environment only goes with its project.
	projects := dev.expect(200, "GET", "/v1/admin/projects", nil).json(t)["data"].([]any)
	var devID string
	for _, p := range projects {
		if p.(map[string]any)["environment"] == "development" {
			devID = p.(map[string]any)["id"].(string)
		}
	}
	if res := dev.do("DELETE", "/v1/admin/projects/"+devID, nil); res.status != 409 {
		t.Fatalf("deleting a development environment alone: %d", res.status)
	}
	dev.expect(204, "DELETE", "/v1/admin/projects/"+second["id"].(string), nil)

	// Users per development environment, and monthly active users.
	saved := service.Plans["pro"]
	t.Cleanup(func() { service.Plans["pro"] = saved })
	limited := saved
	limited.DevelopmentUsers, limited.MonthlyActiveUsers = 1, 1
	service.Plans["pro"] = limited

	dev.expect(201, "POST", "/v1/admin/users", map[string]any{"email": uniqueEmail("d")}, inProject(devID))
	if res := dev.do("POST", "/v1/admin/users", map[string]any{"email": uniqueEmail("d")}, inProject(devID)); res.status != 403 || res.code(t) != "plan_limit" {
		t.Fatalf("second user in a 1-user development environment: %d %s", res.status, res.body)
	}

	app := dev.expect(201, "POST", "/v1/admin/apps", map[string]any{"name": "Shop", "type": "native", "app_url": "https://shop.example.com/"}).json(t)["id"].(string)
	user := e.client()
	email := uniqueEmail("u")
	user.expect(202, "POST", "/v1/signup", map[string]any{"app_id": app, "email": email, "password": goodPass})
	user.expect(204, "POST", "/v1/email/verify", map[string]any{"token": e.mailToken(email, "Confirm your email", 0)})
	user.expect(200, "POST", "/v1/signin/password", map[string]any{"app_id": app, "email": email, "password": goodPass})
	e.settle() // the sign-in marks the user active
	late := e.client()
	if res := late.do("POST", "/v1/signup", map[string]any{"app_id": app, "email": uniqueEmail("late"), "password": goodPass}); res.status != 403 || res.code(t) != "plan_limit" {
		t.Fatalf("sign-up past the monthly active users: %d %s", res.status, res.body)
	}
	// Existing users keep signing in.
	user.expect(200, "POST", "/v1/signin/password", map[string]any{"app_id": app, "email": email, "password": goodPass})
}

func TestWorkspaceMembersAndInvites(t *testing.T) {
	e := newEnv(t, saasOn)
	owner, ownerEmail := e.developer()
	owner.expect(201, "POST", "/v1/me/workspaces", map[string]any{"name": "Team"})
	owner.enrollTOTP()

	mate, mateEmail := e.developer()
	inv := owner.expect(201, "POST", "/v1/admin/workspace/invites", map[string]any{"email": mateEmail, "role": "admin"}).json(t)
	if res := owner.do("POST", "/v1/admin/workspace/invites", map[string]any{"email": mateEmail, "role": "admin"}); res.status != 409 {
		t.Fatalf("second invite to the same address: %d", res.status)
	}
	if res := owner.do("POST", "/v1/admin/workspace/invites", map[string]any{"email": ownerEmail, "role": "member"}); res.status != 409 || res.code(t) != "already_member" {
		t.Fatalf("inviting a member: %d %s", res.status, res.body)
	}
	if res := owner.do("POST", "/v1/admin/workspace/invites", map[string]any{"email": uniqueEmail("x"), "role": "owner"}); res.status != 422 && res.status != 400 {
		t.Fatalf("inviting an owner: %d", res.status)
	}
	token := e.inviteToken(mateEmail)

	// Only the invited address can use it.
	stranger, _ := e.developer()
	if res := stranger.do("POST", "/v1/me/workspace-invites/accept", map[string]any{"token": token}); res.status != 403 || res.code(t) != "invitation_email_mismatch" {
		t.Fatalf("someone else's invitation: %d %s", res.status, res.body)
	}
	joined := mate.expect(200, "POST", "/v1/me/workspace-invites/accept", map[string]any{"token": token}).json(t)
	if joined["role"] != "admin" || joined["name"] != "Team" {
		t.Fatalf("joined: %v", joined)
	}
	if res := mate.do("POST", "/v1/me/workspace-invites/accept", map[string]any{"token": token}); res.status == 200 {
		t.Fatal("invitation used twice")
	}
	mate.enrollTOTP()
	members := owner.expect(200, "GET", "/v1/admin/workspace/members", nil).json(t)
	if len(members["data"].([]any)) != 2 || len(members["invites"].([]any)) != 0 {
		t.Fatalf("members after joining: %v", members)
	}
	_ = inv

	ownerID := owner.expect(200, "GET", "/v1/me", nil).json(t)["id"].(string)
	mateID := mate.expect(200, "GET", "/v1/me", nil).json(t)["id"].(string)

	// Admins can't touch owners, and the last owner stays.
	if res := mate.do("DELETE", "/v1/admin/workspace/members/"+ownerID, nil); res.status != 403 {
		t.Fatalf("admin removing the owner: %d", res.status)
	}
	if res := mate.do("PATCH", "/v1/admin/workspace/members/"+mateID, map[string]any{"role": "owner"}); res.status != 403 {
		t.Fatalf("admin making themself owner: %d", res.status)
	}
	if res := owner.do("PATCH", "/v1/admin/workspace/members/"+ownerID, map[string]any{"role": "admin"}); res.status != 409 || res.code(t) != "last_owner" {
		t.Fatalf("demoting the last owner: %d %s", res.status, res.body)
	}

	// Members read; they don't change anything.
	owner.expect(204, "PATCH", "/v1/admin/workspace/members/"+mateID, map[string]any{"role": "member"})
	if res := mate.do("POST", "/v1/admin/apps", map[string]any{"name": "Nope", "type": "native", "app_url": "https://x.example.com/"}); res.status != 403 {
		t.Fatalf("member writing: %d", res.status)
	}
	mate.expect(200, "GET", "/v1/admin/apps", nil)
	if res := mate.do("POST", "/v1/admin/workspace/invites", map[string]any{"email": uniqueEmail("y"), "role": "member"}); res.status != 403 {
		t.Fatalf("member inviting: %d", res.status)
	}

	// Removed, they lose access at once.
	owner.expect(204, "DELETE", "/v1/admin/workspace/members/"+mateID, nil)
	if res := mate.do("GET", "/v1/admin/apps", nil); res.status != 403 {
		t.Fatalf("removed member: %d", res.status)
	}

	// Open invitations hold seats: the free plan has three.
	owner.expect(201, "POST", "/v1/admin/workspace/invites", map[string]any{"email": uniqueEmail("a"), "role": "member"})
	open := owner.expect(201, "POST", "/v1/admin/workspace/invites", map[string]any{"email": uniqueEmail("b"), "role": "member"}).json(t)
	if res := owner.do("POST", "/v1/admin/workspace/invites", map[string]any{"email": uniqueEmail("c"), "role": "member"}); res.status != 403 || res.code(t) != "plan_limit" {
		t.Fatalf("fourth seat on free: %d %s", res.status, res.body)
	}
	owner.expect(204, "DELETE", "/v1/admin/workspace/invites/"+open["id"].(string), nil)
	owner.expect(201, "POST", "/v1/admin/workspace/invites", map[string]any{"email": uniqueEmail("c"), "role": "member"})
}
