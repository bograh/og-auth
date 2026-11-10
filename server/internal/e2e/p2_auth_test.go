package e2e

import (
	"strings"
	"testing"
	"time"
)

func TestMagicLinkSignInAndSignUp(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")

	// An existing account.
	owner := e.client()
	email := owner.register(appID)
	c := e.client()
	c.expect(202, "POST", "/v1/signin/magic-link", map[string]any{"app_id": appID, "email": email})
	msg := e.waitMail(email, "sign-in link", 0)
	if !strings.Contains(msg.Text, "og_action=magic_link") || !strings.Contains(msg.Text, "15 minutes") {
		t.Fatalf("magic link email:\n%s", msg.Text)
	}
	token := e.mailToken(email, "sign-in link", 0)
	c.adopt(c.expect(200, "POST", "/v1/signin/magic-link/verify", map[string]any{"app_id": appID, "token": token}))
	if got := c.claims()["amr"].([]any); len(got) != 1 || got[0] != "email" {
		t.Fatalf("amr = %v", got)
	}
	// Single use.
	if res := e.client().do("POST", "/v1/signin/magic-link/verify", map[string]any{"app_id": appID, "token": token}); res.status != 400 {
		t.Fatalf("reused magic link: %d", res.status)
	}

	// A new address: the link signs the person up, already verified.
	newcomer := uniqueEmail("newcomer")
	n := e.client()
	n.expect(202, "POST", "/v1/signin/magic-link", map[string]any{"app_id": appID, "email": newcomer})
	n.adopt(n.expect(200, "POST", "/v1/signin/magic-link/verify", map[string]any{"app_id": appID, "token": e.mailToken(newcomer, "sign-in link", 0)}))
	me := n.expect(200, "GET", "/v1/me", nil).json(t)
	if me["email"] != newcomer || me["email_verified"] != true || me["status"] != "active" {
		t.Fatalf("magic-link sign-up: %v", me)
	}

	// Same uniform answer for a malformed-but-unknown address and a real one.
	a := e.client().expect(202, "POST", "/v1/signin/magic-link", map[string]any{"app_id": appID, "email": uniqueEmail("x")})
	b := e.client().expect(202, "POST", "/v1/signin/magic-link", map[string]any{"app_id": appID, "email": email})
	if string(a.body) != string(b.body) {
		t.Fatal("magic-link responses differ")
	}
}

func TestMagicLinkRemovesAPasswordNobodyProved(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	victim := uniqueEmail("victim")
	// An attacker registers the victim's address and never verifies it.
	e.client().expect(202, "POST", "/v1/signup", map[string]any{"app_id": appID, "email": victim, "password": "attacker-password-1"})
	e.mailToken(victim, "Confirm your email", 0)

	// The real owner signs in by magic link.
	c := e.client()
	c.expect(202, "POST", "/v1/signin/magic-link", map[string]any{"app_id": appID, "email": victim})
	c.adopt(c.expect(200, "POST", "/v1/signin/magic-link/verify", map[string]any{"app_id": appID, "token": e.mailToken(victim, "sign-in link", 0)}))
	if res := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": victim, "password": "attacker-password-1"}); res.status != 401 {
		t.Fatalf("attacker's password survived the owner's magic-link sign-in: %d", res.status)
	}
}

func TestMagicLinkStillRequiresMFA(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)
	c.enrollTOTP()

	m := e.client()
	m.expect(202, "POST", "/v1/signin/magic-link", map[string]any{"app_id": appID, "email": email})
	res := m.expect(200, "POST", "/v1/signin/magic-link/verify", map[string]any{"app_id": appID, "token": e.mailToken(email, "sign-in link", 0)}).json(t)
	if res["status"] != "mfa_required" {
		t.Fatalf("magic link skipped MFA: %v", res)
	}
}

func TestStepUpReauthentication(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)
	secret, _ := c.enrollTOTP()
	firstAuth := c.claims()["auth_time"].(float64)

	// Later, a sensitive action is refused until the user proves it's them.
	e.advance(20 * time.Minute)
	c.adopt(c.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": c.refresh}, noAuth()))
	if res := c.do("DELETE", "/v1/me", nil); res.status != 403 || res.code(t) != "reauthentication_required" {
		t.Fatalf("stale session: %d %s", res.status, res.body)
	}
	if res := c.do("POST", "/v1/me/reauthenticate", map[string]any{"method": "password", "password": "wrong-password-1"}); res.status != 401 {
		t.Fatalf("wrong password: %d", res.status)
	}
	c.adopt(c.expect(200, "POST", "/v1/me/reauthenticate", map[string]any{"method": "totp", "code": e.totpCode(secret, e.now())}))
	claims := c.claims()
	if claims["auth_time"].(float64) <= firstAuth+60 || claims["acr"] != "aal2" {
		t.Fatalf("step-up claims: auth_time=%v (was %v) acr=%v", claims["auth_time"], firstAuth, claims["acr"])
	}
	c.expect(204, "DELETE", "/v1/me", nil)
}

func TestIdentityManagement(t *testing.T) {
	e := newEnv(t)
	e.enableProvider("google")
	appID := e.newApp("spa", spaOrigin)
	c := e.browser()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)

	// Link a Google account while signed in, even with a different address.
	res := c.expect(200, "POST", "/v1/me/identities/google/link", map[string]any{"redirect_uri": spaCallback}).json(t)
	authURL := res["authorization_url"].(string)
	state := authURL[strings.Index(authURL, "state=")+6:]
	if i := strings.Index(state, "&"); i >= 0 {
		state = state[:i]
	}
	q := c.finishOAuth("google", e.idp.approve(t, authURL, idpProfile{Sub: "linked-" + email, Email: uniqueEmail("other"), EmailVerified: true}), state)
	if q.Get("og_action") != "identity_linked" {
		t.Fatalf("link: %v", q)
	}
	ids := c.expect(200, "GET", "/v1/me/identities", nil).json(t)["data"].([]any)
	if len(ids) != 2 {
		t.Fatalf("identities: %v", ids)
	}

	// The same Google account cannot be linked to someone else.
	other := e.browser()
	otherEmail := other.register(appID)
	other.signIn(appID, otherEmail, goodPass)
	res = other.expect(200, "POST", "/v1/me/identities/google/link", map[string]any{"redirect_uri": spaCallback}).json(t)
	authURL = res["authorization_url"].(string)
	state = authURL[strings.Index(authURL, "state=")+6:]
	if i := strings.Index(state, "&"); i >= 0 {
		state = state[:i]
	}
	if q := other.finishOAuth("google", e.idp.approve(t, authURL, idpProfile{Sub: "linked-" + email, Email: "x@example.com", EmailVerified: true}), state); q.Get("og_error") != "identity_in_use" {
		t.Fatalf("stealing a linked identity: %v", q)
	}

	// Unlink the password; the last method cannot go.
	var passwordID, googleID string
	for _, i := range ids {
		m := i.(map[string]any)
		if m["provider"] == "password" {
			passwordID = m["id"].(string)
		} else {
			googleID = m["id"].(string)
		}
	}
	c.expect(204, "DELETE", "/v1/me/identities/"+passwordID, nil)
	if res := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": goodPass}); res.status != 401 {
		t.Fatalf("password still works after unlinking: %d", res.status)
	}
	if res := c.do("DELETE", "/v1/me/identities/"+googleID, nil); res.status != 409 || res.code(t) != "last_sign_in_method" {
		t.Fatalf("removed the last sign-in method: %d %s", res.status, res.body)
	}
}

func TestOrganizationsRolesAndClaims(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	admin := e.adminClient()
	tag := strings.ReplaceAll(uniqueEmail("t")[2:12], "-", "")

	// Roles with permissions; unknown permission keys are created on the fly.
	admin.expect(201, "POST", "/v1/admin/roles", map[string]any{"key": "org-admin-" + tag, "name": "Org admin", "permissions": []string{"billing:write", "members:invite"}})
	member := admin.expect(201, "POST", "/v1/admin/roles", map[string]any{"key": "member-" + tag, "name": "Member", "permissions": []string{"billing:read"}}).json(t)
	admin.expect(201, "POST", "/v1/admin/roles", map[string]any{"key": "support-" + tag, "name": "Support staff", "permissions": []string{"tickets:read"}})
	if res := admin.do("POST", "/v1/admin/roles", map[string]any{"key": "member-" + tag, "name": "Dup"}); res.status != 409 {
		t.Fatalf("duplicate role key: %d", res.status)
	}

	org := admin.expect(201, "POST", "/v1/admin/orgs", map[string]any{"name": "Acme Ltd", "slug": "acme-" + tag}).json(t)
	orgID := org["id"].(string)
	if res := admin.do("POST", "/v1/admin/orgs", map[string]any{"name": "Other", "slug": "acme-" + tag}); res.status != 409 {
		t.Fatalf("duplicate slug: %d", res.status)
	}
	if res := admin.do("POST", "/v1/admin/orgs", map[string]any{"name": "Bad", "slug": "Not A Slug"}); res.status != 422 {
		t.Fatalf("bad slug: %d", res.status)
	}

	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)
	userID := c.expect(200, "GET", "/v1/me", nil).json(t)["id"].(string)

	admin.expect(204, "PUT", "/v1/admin/orgs/"+orgID+"/members/"+userID, map[string]any{"role": "org-admin-" + tag})
	admin.expect(204, "POST", "/v1/admin/users/"+userID+"/roles", map[string]any{"role": "support-" + tag})
	if res := admin.do("PUT", "/v1/admin/orgs/"+orgID+"/members/"+userID, map[string]any{"role": "no-such-role"}); res.status != 422 {
		t.Fatalf("unknown role: %d", res.status)
	}

	// Without an active organization: only global roles.
	c.adopt(c.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": c.refresh}, noAuth()))
	if cl := c.claims(); cl["org_id"] != nil || strings.Join(toStrings(cl["roles"]), ",") != "support-"+tag {
		t.Fatalf("claims without org: %v", cl)
	}
	orgs := c.expect(200, "GET", "/v1/me/organizations", nil).json(t)["data"].([]any)
	if len(orgs) != 1 || orgs[0].(map[string]any)["role"] != "org-admin-"+tag {
		t.Fatalf("my organizations: %v", orgs)
	}

	// Switching the active organization adds its role and permissions.
	refreshBefore := c.refresh
	c.adopt(c.expect(200, "PUT", "/v1/me/organization", map[string]any{"org_id": orgID}))
	cl := c.claims()
	if cl["org_id"] != orgID || strings.Join(toStrings(cl["roles"]), ",") != "org-admin-"+tag+",support-"+tag ||
		strings.Join(toStrings(cl["perms"]), ",") != "billing:write,members:invite,tickets:read" {
		t.Fatalf("claims with org: %v", cl)
	}
	if c.refresh != refreshBefore {
		t.Fatal("switching organizations must not issue a new refresh token")
	}
	// The choice sticks across refreshes, and role edits flow into the next token.
	admin.expect(204, "PATCH", "/v1/admin/roles/"+member["id"].(string), map[string]any{"permissions": []string{"billing:read", "reports:read"}})
	admin.expect(204, "PUT", "/v1/admin/orgs/"+orgID+"/members/"+userID, map[string]any{"role": "member-" + tag})
	c.adopt(c.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": c.refresh}, noAuth()))
	if cl := c.claims(); cl["org_id"] != orgID || !strings.Contains(strings.Join(toStrings(cl["perms"]), ","), "reports:read") {
		t.Fatalf("after role change: %v", cl)
	}

	// Not a member: cannot switch in.
	other := admin.expect(201, "POST", "/v1/admin/orgs", map[string]any{"name": "Other", "slug": "other-" + tag}).json(t)
	if res := c.do("PUT", "/v1/me/organization", map[string]any{"org_id": other["id"]}); res.status != 403 {
		t.Fatalf("switched into a foreign org: %d", res.status)
	}

	// The role in use cannot be deleted.
	if res := admin.do("DELETE", "/v1/admin/roles/"+member["id"].(string), nil); res.status != 409 {
		t.Fatalf("deleted a role in use: %d", res.status)
	}

	// Removing the member ends the sessions acting for that organization.
	admin.expect(204, "DELETE", "/v1/admin/orgs/"+orgID+"/members/"+userID, nil)
	if res := c.do("GET", "/v1/me", nil); res.status != 401 {
		t.Fatalf("session acting for the org survived removal: %d", res.status)
	}
	members := admin.expect(200, "GET", "/v1/admin/orgs/"+orgID+"/members", nil).json(t)["data"].([]any)
	if len(members) != 0 {
		t.Fatalf("members after removal: %v", members)
	}
}

func TestOrganizationInvitations(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	admin := e.adminClient()
	tag := strings.ReplaceAll(uniqueEmail("t")[2:12], "-", "")
	admin.expect(201, "POST", "/v1/admin/roles", map[string]any{"key": "member-" + tag, "name": "Member"})
	orgID := admin.expect(201, "POST", "/v1/admin/orgs", map[string]any{"name": "Kente Co", "slug": "kente-" + tag}).json(t)["id"].(string)

	invitee := e.client()
	email := invitee.register(appID)
	invitee.signIn(appID, email, goodPass)
	admin.expect(201, "POST", "/v1/admin/orgs/"+orgID+"/invitations", map[string]any{"email": email, "role": "member-" + tag, "app_id": appID})
	msg := e.waitMail(email, "invited to join Kente Co", 0)
	if !strings.Contains(msg.Text, "og_action=accept_invitation") {
		t.Fatalf("invitation email:\n%s", msg.Text)
	}
	token := e.mailToken(email, "invited to join", 0)

	// A forwarded link does not work for another account.
	stranger := e.client()
	strangerEmail := stranger.register(appID)
	stranger.signIn(appID, strangerEmail, goodPass)
	if res := stranger.do("POST", "/v1/me/invitations/accept", map[string]any{"token": token}); res.status != 403 || res.code(t) != "invitation_email_mismatch" {
		t.Fatalf("forwarded invitation: %d %s", res.status, res.body)
	}

	org := invitee.expect(200, "POST", "/v1/me/invitations/accept", map[string]any{"token": token}).json(t)
	if org["id"] != orgID {
		t.Fatalf("accepted into %v", org)
	}
	if res := invitee.do("POST", "/v1/me/invitations/accept", map[string]any{"token": token}); res.status != 400 {
		t.Fatalf("invitation reused: %d", res.status)
	}
	if pending := admin.expect(200, "GET", "/v1/admin/orgs/"+orgID+"/invitations", nil).json(t)["data"].([]any); len(pending) != 0 {
		t.Fatalf("accepted invitation still pending: %v", pending)
	}
}
