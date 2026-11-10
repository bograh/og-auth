package e2e

import (
	"strings"
	"testing"
	"time"
)

func TestSignUpVerifySignInRefresh(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	email := uniqueEmail("dana")

	c.expect(202, "POST", "/v1/signup", map[string]any{"app_id": appID, "email": email, "password": goodPass})

	// Not usable until the address is verified.
	res := c.do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": goodPass})
	if res.status != 403 || res.code(t) != "email_not_verified" {
		t.Fatalf("unverified sign-in: %d %s", res.status, res.body)
	}

	msg := e.waitMail(email, "Confirm your email", 0)
	if !strings.Contains(msg.Text, "https://app.example.com/welcome?og_action=verify_email&og_token=") {
		t.Fatalf("verification link missing or malformed:\n%s", msg.Text)
	}
	token := e.mailToken(email, "Confirm your email", 0)
	c.expect(204, "POST", "/v1/email/verify", map[string]any{"token": token})
	// Single use.
	if res := c.do("POST", "/v1/email/verify", map[string]any{"token": token}); res.status != 400 || res.code(t) != "invalid_token" {
		t.Fatalf("token reuse: %d %s", res.status, res.body)
	}

	signin := c.signIn(appID, email, goodPass).json(t)
	if signin["status"] != "authenticated" || signin["token_type"] != "Bearer" || signin["expires_in"].(float64) != 600 {
		t.Fatalf("sign-in body: %v", signin)
	}
	// Native apps get the refresh token in the body, and no cookie.
	if !strings.HasPrefix(c.refresh, "rt_") || len(c.cookies()) != 0 {
		t.Fatalf("native app token delivery wrong: refresh=%q cookies=%v", c.refresh, c.cookies())
	}

	me := c.expect(200, "GET", "/v1/me", nil).json(t)
	if me["email"] != email || me["email_verified"] != true || me["status"] != "active" || me["mfa_enabled"] != false {
		t.Fatalf("/me: %v", me)
	}
	for _, leak := range []string{"private_metadata", "server_metadata", "admin_role", "password"} {
		if _, ok := me[leak]; ok {
			t.Errorf("/me exposes %s", leak)
		}
	}

	// Rotation: a new pair comes back and the old access token keeps working until expiry.
	first := c.refresh
	c.adopt(c.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": first}, noAuth()))
	if c.refresh == first {
		t.Fatal("refresh token was not rotated")
	}
	c.expect(200, "GET", "/v1/me", nil)

	sessions := c.expect(200, "GET", "/v1/me/sessions", nil).json(t)["data"].([]any)
	if len(sessions) != 1 {
		t.Fatalf("want 1 session, got %d", len(sessions))
	}
	sess := sessions[0].(map[string]any)
	if sess["current"] != true || sess["device_label"] != "Chrome on macOS" || sess["ip"] != c.ip {
		t.Fatalf("session: %v", sess)
	}
}

func TestRefreshReuseRevokesTheSession(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)

	stolen := c.refresh
	c.adopt(c.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": stolen}, noAuth()))
	current := c.refresh

	// Past the grace window, replaying the rotated token is treated as theft.
	e.advance(e.cfg.Security.RefreshGrace + time.Second)
	thief := e.client()
	if res := thief.do("POST", "/v1/token/refresh", map[string]any{"refresh_token": stolen}); res.status != 401 || res.code(t) != "invalid_refresh_token" {
		t.Fatalf("reuse: %d %s", res.status, res.body)
	}
	// The whole family is dead: the legitimate holder's newest token too.
	if res := c.do("POST", "/v1/token/refresh", map[string]any{"refresh_token": current}, noAuth()); res.status != 401 {
		t.Fatalf("family not revoked: %d %s", res.status, res.body)
	}
	// And the access token stops working on the server at once.
	if res := c.do("GET", "/v1/me", nil); res.status != 401 {
		t.Fatalf("access token still accepted after reuse detection: %d", res.status)
	}
	// The user can sign in again.
	c.signIn(appID, email, goodPass)
}

func TestRefreshGraceWindowToleratesARace(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)
	old := c.refresh

	// Two tabs refresh with the same token almost at once.
	a := c.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": old}, noAuth()).json(t)
	b := c.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": old}, noAuth()).json(t)
	if a["refresh_token"] != b["refresh_token"] || a["access_token"] != b["access_token"] {
		t.Fatal("retry within the grace window must return the same pair")
	}
	// Only once: a third use fails, but does not kill the session.
	if res := c.do("POST", "/v1/token/refresh", map[string]any{"refresh_token": old}, noAuth()); res.status != 401 {
		t.Fatalf("third use: %d", res.status)
	}
	c.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": a["refresh_token"]}, noAuth())
}

func TestRefreshRejectsGarbageAndForeignSecrets(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)

	id, _, _ := strings.Cut(c.refresh, ".")
	for _, bad := range []string{"", "nope", "rt_abc.def", id + ".AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"} {
		if res := c.do("POST", "/v1/token/refresh", map[string]any{"refresh_token": bad}, noAuth()); res.status != 401 {
			t.Errorf("token %q: status %d", bad, res.status)
		}
	}
	// A wrong secret for a real token ID must not revoke the session.
	c.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": c.refresh}, noAuth())
}

func TestSessionExpiry(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)

	c.signIn(appID, email, goodPass)
	e.advance(e.cfg.Tokens.AccessTTL + time.Second)
	if res := c.do("GET", "/v1/me", nil); res.status != 401 {
		t.Fatalf("expired access token accepted: %d", res.status)
	}
	// Refresh keeps the session alive and slides the idle timeout.
	c.adopt(c.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": c.refresh}, noAuth()))
	e.advance(e.cfg.Tokens.SessionIdleTTL - time.Hour)
	c.adopt(c.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": c.refresh}, noAuth()))

	// Idle for longer than the idle timeout: the session is over.
	e.advance(e.cfg.Tokens.SessionIdleTTL + time.Minute)
	if res := c.do("POST", "/v1/token/refresh", map[string]any{"refresh_token": c.refresh}, noAuth()); res.status != 401 {
		t.Fatalf("idle session refreshed: %d", res.status)
	}
}

func TestEnumerationResistance(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	existing := c.register(appID)
	unknown := uniqueEmail("ghost")

	// Sign-up: identical response; the owner is told by email instead.
	a := c.expect(202, "POST", "/v1/signup", map[string]any{"app_id": appID, "email": existing, "password": goodPass + "-other"})
	b := c.expect(202, "POST", "/v1/signup", map[string]any{"app_id": appID, "email": unknown, "password": goodPass})
	if string(a.body) != string(b.body) {
		t.Fatalf("sign-up responses differ:\n%s\n%s", a.body, b.body)
	}
	e.waitMail(existing, "already have", 0)
	// The second sign-up must not have changed the existing password.
	e.client().signIn(appID, existing, goodPass)

	// Sign-in: unknown account and wrong password are indistinguishable.
	wrong := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": existing, "password": "wrong-password-1"})
	ghost := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": uniqueEmail("nobody"), "password": "wrong-password-1"})
	if wrong.status != 401 || ghost.status != 401 || wrong.code(t) != ghost.code(t) || wrong.json(t)["detail"] != ghost.json(t)["detail"] {
		t.Fatalf("sign-in responses differ:\n%s\n%s", wrong.body, ghost.body)
	}

	// Forgot password and resend: identical, and nothing is sent to strangers.
	nobody := uniqueEmail("nobody")
	f1 := c.expect(202, "POST", "/v1/password/forgot", map[string]any{"app_id": appID, "email": existing})
	f2 := c.expect(202, "POST", "/v1/password/forgot", map[string]any{"app_id": appID, "email": nobody})
	r1 := c.expect(202, "POST", "/v1/email/verify/resend", map[string]any{"app_id": appID, "email": existing})
	r2 := c.expect(202, "POST", "/v1/email/verify/resend", map[string]any{"app_id": appID, "email": nobody})
	if string(f1.body) != string(f2.body) || string(r1.body) != string(r2.body) {
		t.Fatal("forgot/resend responses differ")
	}
	e.waitMail(existing, "Reset your", 0)
	e.settle()
	if n := e.mail.count(nobody); n != 0 {
		t.Fatalf("%d emails sent to an address with no account", n)
	}
	// Already verified: resend sends nothing.
	if _, sent := e.mail.find(existing, "Confirm your email", 1); sent {
		t.Fatal("verification resent to an already verified account")
	}
}

func TestPreHijackedSignUpDoesNotKeepTheAttackersPassword(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	victim := uniqueEmail("victim")

	// An attacker registers the victim's address first, never verifying it.
	e.client().expect(202, "POST", "/v1/signup", map[string]any{"app_id": appID, "email": victim, "password": "attacker-password-1"})
	e.mailToken(victim, "Confirm your email", 0)

	// The real owner signs up later and verifies with their own link.
	c := e.client()
	c.expect(202, "POST", "/v1/signup", map[string]any{"app_id": appID, "email": victim, "password": goodPass})
	oldLink, newLink := e.mailToken(victim, "Confirm your email", 0), e.mailToken(victim, "Confirm your email", 1)
	if res := c.do("POST", "/v1/email/verify", map[string]any{"token": oldLink}); res.status != 400 {
		t.Fatalf("superseded verification link still works: %d", res.status)
	}
	c.expect(204, "POST", "/v1/email/verify", map[string]any{"token": newLink})

	if res := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": victim, "password": "attacker-password-1"}); res.status != 401 {
		t.Fatalf("attacker's password works on the verified account: %d", res.status)
	}
	c.signIn(appID, victim, goodPass)
}

func TestPasswordPolicy(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	cases := map[string]string{
		"short":                  "at least 10",
		"password123456":         "data breach",
		strings.Repeat("x", 129): "at most 128",
	}
	for pw, want := range cases {
		res := c.do("POST", "/v1/signup", map[string]any{"app_id": appID, "email": uniqueEmail("pw"), "password": pw})
		if res.status != 422 || !strings.Contains(string(res.body), want) || !strings.Contains(string(res.body), `"field":"password"`) {
			t.Errorf("password %q: %d %s", pw[:min(len(pw), 16)], res.status, res.body)
		}
		if strings.Contains(string(res.body), pw) {
			t.Errorf("response echoes the password")
		}
	}
	// No composition rules: a long all-lowercase passphrase is fine.
	c.expect(202, "POST", "/v1/signup", map[string]any{"app_id": appID, "email": uniqueEmail("pw"), "password": "just lowercase words"})
	if res := c.do("POST", "/v1/signup", map[string]any{"app_id": appID, "email": "not-an-email", "password": goodPass}); res.status != 422 {
		t.Errorf("invalid email: %d", res.status)
	}
	if res := c.do("POST", "/v1/signup", map[string]any{"app_id": "00000000-0000-0000-0000-000000000000", "email": uniqueEmail("x"), "password": goodPass}); res.status != 400 || res.code(t) != "unknown_app" {
		t.Errorf("unknown app: %d %s", res.status, res.body)
	}
}

func TestPasswordResetRevokesEverySession(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	phone, laptop := e.client(), e.client()
	email := phone.register(appID)
	phone.signIn(appID, email, goodPass)
	laptop.signIn(appID, email, goodPass)

	e.client().expect(202, "POST", "/v1/password/forgot", map[string]any{"app_id": appID, "email": email})
	token := e.mailToken(email, "Reset your", 0)

	const newPass = "a-brand-new-passphrase"
	if res := e.client().do("POST", "/v1/password/reset", map[string]any{"token": token, "new_password": "short"}); res.status != 422 {
		t.Fatalf("weak password accepted: %d", res.status)
	}
	e.client().expect(204, "POST", "/v1/password/reset", map[string]any{"token": token, "new_password": newPass})
	if res := e.client().do("POST", "/v1/password/reset", map[string]any{"token": token, "new_password": newPass + "2"}); res.status != 400 {
		t.Fatalf("reset token reused: %d", res.status)
	}

	for name, c := range map[string]*client{"phone": phone, "laptop": laptop} {
		if res := c.do("GET", "/v1/me", nil); res.status != 401 {
			t.Errorf("%s access token survived a password reset: %d", name, res.status)
		}
		if res := c.do("POST", "/v1/token/refresh", map[string]any{"refresh_token": c.refresh}, noAuth()); res.status != 401 {
			t.Errorf("%s refresh token survived a password reset: %d", name, res.status)
		}
	}
	if res := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": goodPass}); res.status != 401 {
		t.Fatalf("old password still works: %d", res.status)
	}
	// A token minted right after the reset must be accepted (same-second iat).
	fresh := e.client()
	fresh.signIn(appID, email, newPass)
	fresh.expect(200, "GET", "/v1/me", nil)
	e.waitMail(email, "password was changed", 0)
}

func TestChangePasswordKeepsThisDeviceOnly(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	here, there := e.client(), e.client()
	email := here.register(appID)
	here.signIn(appID, email, goodPass)
	there.signIn(appID, email, goodPass)

	if res := here.do("POST", "/v1/me/password", map[string]any{"current_password": "not-my-password", "new_password": "another-good-passphrase"}); res.status != 422 {
		t.Fatalf("wrong current password: %d %s", res.status, res.body)
	}
	here.expect(204, "POST", "/v1/me/password", map[string]any{"current_password": goodPass, "new_password": "another-good-passphrase"})

	here.expect(200, "GET", "/v1/me", nil)
	here.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": here.refresh}, noAuth())
	if res := there.do("GET", "/v1/me", nil); res.status != 401 {
		t.Fatalf("other device not signed out: %d", res.status)
	}
	e.client().signIn(appID, email, "another-good-passphrase")
}

func TestChangeEmail(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)
	next := uniqueEmail("renamed")

	c.expect(202, "POST", "/v1/me/email", map[string]any{"new_email": next, "current_password": goodPass})
	// Nothing changes until the new address is confirmed.
	if me := c.expect(200, "GET", "/v1/me", nil).json(t); me["email"] != email {
		t.Fatalf("email changed before confirmation: %v", me["email"])
	}
	token := e.mailToken(next, "Confirm your new email", 0)
	e.client().expect(204, "POST", "/v1/email/verify", map[string]any{"token": token})

	// REV-3: the change ends every session.
	if res := c.do("GET", "/v1/me", nil); res.status != 401 {
		t.Fatalf("session survived email change: %d", res.status)
	}
	if res := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": goodPass}); res.status != 401 {
		t.Fatalf("old address still signs in: %d", res.status)
	}
	c.signIn(appID, next, goodPass)

	// Asking for an address someone else has: same answer, no email.
	other := e.client().register(appID)
	c.expect(202, "POST", "/v1/me/email", map[string]any{"new_email": other, "current_password": goodPass})
	e.settle()
	if _, sent := e.mail.find(other, "Confirm your new email", 0); sent {
		t.Fatal("change-email confirmation sent for an address that is taken")
	}
}

func TestProfileUpdateAndAccountDeletion(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)

	me := c.expect(200, "PATCH", "/v1/me", map[string]any{"display_name": "Dana K.", "locale": "en-GH"}).json(t)
	if me["display_name"] != "Dana K." || me["locale"] != "en-GH" {
		t.Fatalf("update: %v", me)
	}
	// null clears a field; absent fields are untouched.
	me = c.expect(200, "PATCH", "/v1/me", map[string]any{"locale": nil}).json(t)
	if _, has := me["locale"]; has || me["display_name"] != "Dana K." {
		t.Fatalf("null did not clear locale, or display_name was touched: %v", me)
	}
	// Fields a user must not control are ignored.
	c.expect(200, "PATCH", "/v1/me", map[string]any{"status": "active", "email": "x@y.zz", "admin_role": "owner", "email_verified": true})
	if me = c.expect(200, "GET", "/v1/me", nil).json(t); me["email"] != email {
		t.Fatalf("PATCH /me changed the email: %v", me["email"])
	}

	// Deleting the account needs a fresh sign-in.
	e.advance(11 * time.Minute)
	c.adopt(c.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": c.refresh}, noAuth()))
	if res := c.do("DELETE", "/v1/me", nil); res.status != 403 || res.code(t) != "reauthentication_required" {
		t.Fatalf("stale session deleted the account: %d %s", res.status, res.body)
	}
	c.signIn(appID, email, goodPass)
	c.expect(204, "DELETE", "/v1/me", nil)
	if res := c.do("GET", "/v1/me", nil); res.status != 401 {
		t.Fatalf("deleted account still authenticated: %d", res.status)
	}
	if res := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": goodPass}); res.status != 401 {
		t.Fatalf("deleted account can sign in: %d", res.status)
	}
	// The address is free again.
	e.client().expect(202, "POST", "/v1/signup", map[string]any{"app_id": appID, "email": email, "password": goodPass})
	e.mailToken(email, "Confirm your email", 1)
}
