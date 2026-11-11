package e2e

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// ssoSetup is a SAML connection for a fresh domain, with an organization
// and two roles to map groups to.
type ssoSetup struct {
	e                   *env
	op                  *client
	idp                 *samlIDP
	appID               uuid.UUID
	domain, connID, org string
	acs, audience       string
	admin, member       string
	input               map[string]any
}

func newSSOSetup(t *testing.T, e *env, extra map[string]any) *ssoSetup {
	t.Helper()
	s := &ssoSetup{e: e, op: e.operator(), idp: newSAMLIDP(t), appID: e.newApp("spa", spaOrigin)}
	tag := strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	s.domain = "corp-" + tag + ".com"
	s.org = s.op.expect(201, "POST", "/v1/admin/orgs", map[string]any{"name": "Corp", "slug": "corp-" + tag}).json(t)["id"].(string)
	s.admin, s.member = "admin-"+tag, "member-"+tag
	s.op.expect(201, "POST", "/v1/admin/roles", map[string]any{"key": s.admin, "name": "Admin"})
	s.op.expect(201, "POST", "/v1/admin/roles", map[string]any{"key": s.member, "name": "Member"})
	s.input = map[string]any{
		"name": "Corp Entra", "domains": []string{s.domain}, "idp_entity_id": idpEntity,
		"idp_sso_url": "https://idp.acme.example/sso", "idp_certificate": []string{s.idp.pem}, "email_attribute": "email",
	}
	for k, v := range extra {
		s.input[k] = v
	}
	conn := s.op.expect(201, "POST", "/v1/admin/sso/connections", s.input).json(t)
	s.connID, s.acs, s.audience = conn["id"].(string), conn["acs_url"].(string), conn["sp_entity_id"].(string)
	return s
}

func (s *ssoSetup) update(t *testing.T, changes map[string]any) map[string]any {
	t.Helper()
	for k, v := range changes {
		s.input[k] = v
	}
	return s.op.expect(200, "PUT", "/v1/admin/sso/connections/"+s.connID, s.input).json(t)
}

// signIn runs SP-initiated sign-in for email with the given assertion
// details and returns the signed-in browser.
func (s *ssoSetup) signIn(t *testing.T, email string, a assertion) *client {
	t.Helper()
	b := s.e.browser()
	res := b.expect(200, "POST", "/v1/sso/start", map[string]any{"app_id": s.appID, "email": email, "redirect_uri": "https://app.example.com/callback"}).json(t)
	reqID, relay := requestID(t, res["authorization_url"].(string))
	a.inResponseTo, a.audience, a.recipient, a.nameID, a.email = reqID, s.audience, s.acs, "entra|"+email, email
	st, loc := b.postACS(t, s.connID, s.idp.response(t, a), relay)
	if st != http.StatusSeeOther || loc.Query().Get("og_action") != "signed_in" {
		t.Fatalf("sso sign-in: %d %v\n%s", st, loc, grepLogs(s.e.logs.String(), "saml"))
	}
	b.csrf = b.expect(200, "GET", "/v1/csrf", nil).json(t)["csrf_token"].(string)
	b.adopt(b.expect(200, "POST", "/v1/token/refresh", nil, noAuth()))
	return b
}

func orgRoles(t *testing.T, c *client) []string {
	t.Helper()
	var out []string
	for _, m := range c.expect(200, "GET", "/v1/me/organizations", nil).json(t)["data"].([]any) {
		out = append(out, m.(map[string]any)["role"].(string))
	}
	return out
}

func TestSSOGroupsMapToRoles(t *testing.T) {
	e := newEnv(t)
	s := newSSOSetup(t, e, nil)
	mappings := []map[string]any{{"group": "Corp Admins", "role": s.admin}, {"group": "Staff", "role": s.member}}

	// Mappings need an organization, a groups attribute and real roles.
	if res := s.op.do("PUT", "/v1/admin/sso/connections/"+s.connID, merge(s.input, map[string]any{"org_id": s.org, "group_roles": mappings})); res.status != 422 {
		t.Fatalf("mappings without a groups attribute: %d", res.status)
	}
	if res := s.op.do("PUT", "/v1/admin/sso/connections/"+s.connID, merge(s.input, map[string]any{"org_id": s.org, "groups_attribute": "groups",
		"group_roles": []map[string]any{{"group": "x", "role": "no-such-role"}}})); res.status != 422 {
		t.Fatalf("unknown role: %d", res.status)
	}
	conn := s.update(t, map[string]any{"org_id": s.org, "groups_attribute": "groups", "group_roles": mappings})
	if gr := conn["group_roles"].([]any); len(gr) != 2 || gr[0].(map[string]any)["group"] != "Corp Admins" {
		t.Fatalf("group roles: %v", conn["group_roles"])
	}

	email := "kofi@" + s.domain
	// The first mapped group the user is in wins.
	b := s.signIn(t, email, assertion{groups: []string{"Staff", "Corp Admins"}})
	if roles := orgRoles(t, b); len(roles) != 1 || roles[0] != s.admin {
		t.Fatalf("roles: %v", roles)
	}
	// The role follows the groups on the next sign-in, and so does the name.
	b = s.signIn(t, email, assertion{groups: []string{"Staff"}, name: "Kofi Mensah"})
	if roles := orgRoles(t, b); len(roles) != 1 || roles[0] != s.member {
		t.Fatalf("roles after leaving Corp Admins: %v", roles)
	}
	if me := b.expect(200, "GET", "/v1/me", nil).json(t); me["display_name"] != "Kofi Mensah" {
		t.Fatalf("name not updated: %v", me["display_name"])
	}
	// In no mapped group and no default role: out of the organization.
	b = s.signIn(t, email, assertion{groups: []string{"Contractors"}})
	if roles := orgRoles(t, b); len(roles) != 0 {
		t.Fatalf("still a member: %v", roles)
	}
	// With a default role, they fall back to it instead.
	s.update(t, map[string]any{"default_role": s.member})
	b = s.signIn(t, email, assertion{})
	if roles := orgRoles(t, b); len(roles) != 1 || roles[0] != s.member {
		t.Fatalf("default role: %v", roles)
	}
}

func TestSSOEnforcement(t *testing.T) {
	e := newEnv(t)
	s := newSSOSetup(t, e, nil)
	app := s.appID

	// Someone in the domain signed up with a password before enforcement.
	c := e.browser()
	email := "ama@" + s.domain
	c.expect(202, "POST", "/v1/signup", map[string]any{"app_id": app, "email": email, "password": goodPass})
	c.expect(204, "POST", "/v1/email/verify", map[string]any{"token": e.mailToken(email, "Confirm your email", 0)})
	c.signIn(app, email, goodPass)

	conn := s.update(t, map[string]any{"enforce": true})
	if conn["enforce"] != true {
		t.Fatalf("enforce: %v", conn)
	}
	refused := func(name string, res response) {
		t.Helper()
		if res.status != 403 || res.code(t) != "sso_required" {
			t.Fatalf("%s: %d %s", name, res.status, res.body)
		}
	}
	refused("password", e.browser().do("POST", "/v1/signin/password", map[string]any{"app_id": app, "email": email, "password": goodPass}))
	refused("sign-up", e.browser().do("POST", "/v1/signup", map[string]any{"app_id": app, "email": "new@" + s.domain, "password": goodPass}))
	refused("magic link", e.browser().do("POST", "/v1/signin/magic-link", map[string]any{"app_id": app, "email": email}))
	refused("sign-in code", e.browser().do("POST", "/v1/signin/code", map[string]any{"app_id": app, "email": email}))
	// A wrong password still reads as a wrong password: enforcement is
	// checked once the first factor is proven.
	if res := e.browser().do("POST", "/v1/signin/password", map[string]any{"app_id": app, "email": email, "password": "wrong-password-1"}); res.status != 401 {
		t.Fatalf("wrong password: %d", res.status)
	}

	// SSO itself works, for the same account.
	b := s.signIn(t, email, assertion{})
	if me := b.expect(200, "GET", "/v1/me", nil).json(t); me["email"] != email {
		t.Fatalf("me: %v", me)
	}
	// Other domains are unaffected.
	other := e.browser()
	other.signIn(app, other.register(app), goodPass)

	// Disabling the connection lifts enforcement with it.
	s.update(t, map[string]any{"enabled": false})
	e.browser().signIn(app, email, goodPass)
}

func merge(a, b map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}
