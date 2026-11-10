package e2e

import (
	"context"
	"testing"

	"github.com/og-auth/og-auth/server/internal/service"
)

// `og-auth admin create` promotes an existing user or creates a new one;
// either way the operator ends up active, verified and able to sign in.
func TestCreateAdmin(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	email := uniqueEmail("root")

	if _, err := e.svc.CreateAdmin(ctx, email, "short"); err == nil {
		t.Fatal("weak operator password accepted")
	}
	if _, err := e.svc.CreateAdmin(ctx, "not-an-email", goodPass); err == nil {
		t.Fatal("invalid email accepted")
	}
	user, err := e.svc.CreateAdmin(ctx, email, goodPass)
	if err != nil {
		t.Fatal(err)
	}
	if user.Status != "active" && user.EmailVerifiedAt == nil {
		t.Fatalf("operator not active/verified: %+v", user)
	}
	c := e.client()
	c.signIn(service.DashboardAppID, email, goodPass)
	if me := c.expect(200, "GET", "/v1/me", nil).json(t); me["email"] != email {
		t.Fatalf("/me: %v", me)
	}

	// Running it again for the same address resets the password, not a duplicate.
	again, err := e.svc.CreateAdmin(ctx, email, goodPass+"-rotated")
	if err != nil || again.ID != user.ID {
		t.Fatalf("second run: id %v vs %v, err %v", again.ID, user.ID, err)
	}
	e.client().signIn(service.DashboardAppID, email, goodPass+"-rotated")

	// Promoting an existing ordinary user.
	appID := e.newApp("native")
	member := e.client()
	memberEmail := member.register(appID)
	if _, err := e.svc.CreateAdmin(ctx, memberEmail, goodPass); err != nil {
		t.Fatal(err)
	}
	member.signIn(appID, memberEmail, goodPass)
	if res := member.do("GET", "/v1/admin/users", nil); res.status != 403 || res.code(t) != "mfa_required" {
		t.Fatalf("promoted user without MFA: %d %s", res.status, res.body)
	}
}
