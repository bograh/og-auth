package e2e

import (
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// signInExpectingEnrollment signs in with a password and returns the
// enrollment token from an mfa_enrollment_required answer.
func (c *client) signInExpectingEnrollment(appID uuid.UUID, email string) string {
	c.t.Helper()
	res := c.expect(200, "POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": goodPass}, noAuth()).json(c.t)
	if res["status"] != "mfa_enrollment_required" || res["access_token"] != nil || res["refresh_token"] != nil {
		c.t.Fatalf("expected an enrollment challenge, got %v", res)
	}
	return res["mfa_token"].(string)
}

func TestMFAPolicyRequiredByApp(t *testing.T) {
	e := newEnv(t)
	admin := e.adminClient()
	appID := e.newApp("native")
	email := e.client().register(appID)

	app := admin.expect(200, "PATCH", "/v1/admin/apps/"+appID.String(), map[string]any{"mfa_policy": "required"}).json(t)
	if app["mfa_policy"] != "required" {
		t.Fatalf("app: %v", app)
	}
	if res := admin.do("PATCH", "/v1/admin/apps/"+appID.String(), map[string]any{"mfa_policy": "sometimes"}); res.status != 422 {
		t.Fatalf("bad policy: %d", res.status)
	}

	c := e.client()
	token := c.signInExpectingEnrollment(appID, email)
	// The enrollment token is not a bearer token, nor an MFA challenge.
	if res := c.do("GET", "/v1/me", nil, withBearer(token)); res.status != 401 {
		t.Fatalf("enrollment token as bearer: %d", res.status)
	}
	if res := c.do("POST", "/v1/mfa/challenge/verify", map[string]any{"mfa_token": token, "method": "totp", "code": "123456"}); res.status != 401 {
		t.Fatalf("enrollment token as challenge: %d", res.status)
	}

	enroll := c.expect(201, "POST", "/v1/mfa/enrollment/totp", map[string]any{"mfa_token": token, "name": "Phone"}).json(t)
	secret, factorID := enroll["secret"].(string), enroll["factor_id"].(string)
	if res := c.do("POST", "/v1/mfa/enrollment/totp/confirm", map[string]any{"mfa_token": token, "factor_id": factorID, "code": "000000"}); res.status != 400 {
		t.Fatalf("wrong code: %d %s", res.status, res.body)
	}
	// Only the factor this challenge started can complete it.
	if res := c.do("POST", "/v1/mfa/enrollment/totp/confirm", map[string]any{"mfa_token": token, "factor_id": uuid.NewString(), "code": "000000"}); res.status != 404 {
		t.Fatalf("other factor: %d", res.status)
	}
	done := c.expect(200, "POST", "/v1/mfa/enrollment/totp/confirm",
		map[string]any{"mfa_token": token, "factor_id": factorID, "code": e.totpCode(secret, e.now())})
	body := done.json(t)
	if body["status"] != "authenticated" || len(body["recovery_codes"].([]any)) != 10 {
		t.Fatalf("enrollment result: %v", body)
	}
	c.adopt(done)
	if amr := c.claims()["amr"].([]any); !slices.Contains(amr, any("mfa")) {
		t.Fatalf("amr after enrollment: %v", amr)
	}
	c.expect(200, "GET", "/v1/me", nil)
	if res := c.do("POST", "/v1/mfa/enrollment/totp/confirm", map[string]any{"mfa_token": token, "factor_id": factorID, "code": "000000"}); res.status != 401 {
		t.Fatalf("enrollment token reused: %d", res.status)
	}

	// From now on the user simply gets the usual challenge.
	e.client().startMFASignIn(appID, email)
}

func TestMFAPolicyRequiredByRoleAtRefresh(t *testing.T) {
	e := newEnv(t)
	admin := e.adminClient()
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)
	userID := c.expect(200, "GET", "/v1/me", nil).json(t)["id"].(string)

	tag := strings.ReplaceAll(uniqueEmail("t")[2:12], "-", "")
	role := admin.expect(201, "POST", "/v1/admin/roles", map[string]any{"key": "finance-" + tag, "name": "Finance", "requires_mfa": true}).json(t)
	if role["requires_mfa"] != true {
		t.Fatalf("role: %v", role)
	}
	admin.expect(204, "POST", "/v1/admin/users/"+userID+"/roles", map[string]any{"role": "finance-" + tag})

	// The next refresh ends the session: it was not two-step verified.
	if res := c.do("POST", "/v1/token/refresh", map[string]any{"refresh_token": c.refresh}, noAuth()); res.status != 401 || res.code(t) != "mfa_required" {
		t.Fatalf("refresh under a new policy: %d %s", res.status, res.body)
	}
	c.expect(401, "GET", "/v1/me", nil)
	e.client().signInExpectingEnrollment(appID, email)

	// Turning the requirement off on the role lifts it.
	admin.expect(204, "PATCH", "/v1/admin/roles/"+role["id"].(string), map[string]any{"requires_mfa": false})
	e.client().signIn(appID, email, goodPass)
}

func TestMFAPolicyRequiredByOrganization(t *testing.T) {
	e := newEnv(t)
	admin := e.adminClient()
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)
	userID := c.expect(200, "GET", "/v1/me", nil).json(t)["id"].(string)

	tag := strings.ReplaceAll(uniqueEmail("t")[2:12], "-", "")
	admin.expect(201, "POST", "/v1/admin/roles", map[string]any{"key": "member-" + tag, "name": "Member"})
	org := admin.expect(201, "POST", "/v1/admin/orgs", map[string]any{"name": "Bank", "slug": "bank-" + tag, "requires_mfa": true}).json(t)
	if org["requires_mfa"] != true {
		t.Fatalf("org: %v", org)
	}
	admin.expect(204, "PUT", "/v1/admin/orgs/"+org["id"].(string)+"/members/"+userID, map[string]any{"role": "member-" + tag})
	e.client().signInExpectingEnrollment(appID, email)

	// Leaving the organization lifts it.
	admin.expect(204, "DELETE", "/v1/admin/orgs/"+org["id"].(string)+"/members/"+userID, nil)
	e.client().signIn(appID, email, goodPass)

	// Back in: enrolling once satisfies the policy, and later sign-ins get
	// the usual challenge.
	admin.expect(204, "PUT", "/v1/admin/orgs/"+org["id"].(string)+"/members/"+userID, map[string]any{"role": "member-" + tag})
	d := e.client()
	token := d.signInExpectingEnrollment(appID, email)
	enroll := d.expect(201, "POST", "/v1/mfa/enrollment/totp", map[string]any{"mfa_token": token}).json(t)
	d.adopt(d.expect(200, "POST", "/v1/mfa/enrollment/totp/confirm", map[string]any{
		"mfa_token": token, "factor_id": enroll["factor_id"], "code": e.totpCode(enroll["secret"].(string), e.now()),
	}))
	// A refresh of a two-step verified session is unaffected.
	d.adopt(d.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": d.refresh}, noAuth()))
	e.client().startMFASignIn(appID, email)
}

func TestMFAPolicyOfRelyingParty(t *testing.T) {
	e := newEnv(t)
	o := newOIDCSetup(t, e, false)
	e.operator().expect(200, "PATCH", "/v1/admin/apps/"+o.client.String(), map[string]any{"mfa_policy": "required"})

	p := newPKCE()
	loc := o.authorize(t, url.Values{"code_challenge": {p.challenge}, "code_challenge_method": {"S256"}})
	id := loc.Query().Get("og_token")
	// The portal session was not two-step verified: approval is refused
	// rather than handing the relying party an unverified session.
	if req := o.user.expect(200, "GET", "/v1/oauth2/requests/"+id, nil).json(t); req["mfa_required"] != true {
		t.Fatalf("request: %v", req)
	}
	if res := o.user.do("POST", "/v1/oauth2/requests/"+id+"/decision", map[string]any{"approve": true}); res.status != 403 || res.code(t) != "mfa_required" {
		t.Fatalf("decision: %d %s", res.status, res.body)
	}

	// Turning MFA on in the portal satisfies it.
	o.user.enrollTOTP()
	if req := o.user.expect(200, "GET", "/v1/oauth2/requests/"+id, nil).json(t); req["mfa_required"] != false {
		t.Fatalf("request after enrolling: %v", req)
	}
	cb := o.approve(t, loc)
	if status, tok := o.exchange(t, cb.Query().Get("code"), p.verifier); status != 200 {
		t.Fatalf("exchange: %d %v", status, tok)
	}
}
