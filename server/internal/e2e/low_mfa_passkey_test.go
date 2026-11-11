package e2e

import (
	"slices"
	"testing"
)

func TestRequiredEnrollmentWithAPasskey(t *testing.T) {
	e := newEnv(t)
	admin := e.adminClient()
	appID := e.newApp("native")
	email := e.client().register(appID)
	admin.expect(200, "PATCH", "/v1/admin/apps/"+appID.String(), map[string]any{"mfa_policy": "required"})

	c := e.client()
	token := c.signInExpectingEnrollment(appID, email)
	key := newAuthenticator(t)
	begin := c.expect(200, "POST", "/v1/mfa/enrollment/passkey", map[string]any{"mfa_token": token, "name": "Laptop"}, noAuth()).json(t)
	done := c.expect(200, "POST", "/v1/mfa/enrollment/passkey/confirm", map[string]any{
		"mfa_token": token, "challenge_id": begin["challenge_id"], "credential": key.create(begin["options"].(map[string]any)),
	}, noAuth()).json(t)
	if done["status"] != "authenticated" || len(done["recovery_codes"].([]any)) != 10 {
		t.Fatalf("passkey enrollment: %v", done)
	}
	c.adopt(response{status: 200, body: mustJSON(done)})
	if amr := c.claims()["amr"].([]any); !slices.Contains(amr, any("mfa")) || !slices.Contains(amr, any("hwk")) {
		t.Fatalf("amr: %v", amr)
	}
	// The token is spent.
	if res := c.do("POST", "/v1/mfa/enrollment/passkey", map[string]any{"mfa_token": token}, noAuth()); res.status != 401 {
		t.Fatalf("token reused: %d", res.status)
	}
	// Next time the passkey is the second factor.
	again := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": goodPass}, noAuth()).json(t)
	if again["status"] != "mfa_required" {
		t.Fatalf("second sign-in: %v", again)
	}
}

func TestPasskeyRegistrationStepsUpTheSession(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	c.signIn(appID, c.register(appID), goodPass)
	c.registerPasskey(newAuthenticator(t))
	// The server-side session is two-step verified now; a refresh shows it.
	refreshed := e.client()
	refreshed.adopt(c.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": c.refresh}, noAuth()))
	if amr := refreshed.claims()["amr"].([]any); !slices.Contains(amr, any("mfa")) {
		t.Fatalf("amr after adding a passkey: %v", amr)
	}
}

func TestMFAPolicyAppliesAtOnce(t *testing.T) {
	e := newEnv(t)
	admin := e.adminClient()
	appID := e.newApp("native")
	c := e.client()
	c.signIn(appID, c.register(appID), goodPass)
	verified := e.client()
	verified.signIn(appID, verified.register(appID), goodPass)
	verified.enrollTOTP() // this session is two-step verified now
	c.expect(200, "GET", "/v1/me", nil)

	admin.expect(200, "PATCH", "/v1/admin/apps/"+appID.String(), map[string]any{"mfa_policy": "required"})
	// Ended now, not at the next refresh; the verified session carries on.
	if res := c.do("GET", "/v1/me", nil); res.status != 401 {
		t.Fatalf("unverified session after the policy: %d", res.status)
	}
	verified.expect(200, "GET", "/v1/me", nil)
	e.settle()
	if events := admin.expect(200, "GET", "/v1/admin/audit-events?action=mfa.policy_enforced", nil).json(t)["data"].([]any); len(events) == 0 {
		t.Fatal("enforcement not audited")
	}
}
