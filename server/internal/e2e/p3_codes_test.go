package e2e

import (
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
)

var sixDigits = regexp.MustCompile(`\b(\d{6})\b`)

func (e *env) emailedCode(to string, nth int) string {
	e.t.Helper()
	msg := e.waitMail(to, "sign-in code", nth)
	m := sixDigits.FindStringSubmatch(msg.Text)
	if m == nil {
		e.t.Fatalf("no code in email:\n%s", msg.Text)
	}
	return m[1]
}

func TestEmailSignInCodes(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	otherApp := e.newApp("native")
	email := uniqueEmail("code")

	c := e.client()
	tok := c.expect(202, "POST", "/v1/signin/code", map[string]any{"app_id": appID, "email": email}).json(t)["code_token"].(string)
	code := e.emailedCode(email, 0)
	// The code is bound to its app.
	if r := c.do("POST", "/v1/signin/code/verify", map[string]any{"app_id": otherApp, "code_token": tok, "code": code}); r.status != 401 {
		t.Fatalf("code used on another app: %d", r.status)
	}
	tok = c.expect(202, "POST", "/v1/signin/code", map[string]any{"app_id": appID, "email": email}).json(t)["code_token"].(string)
	code = e.emailedCode(email, 1)
	c.adopt(c.expect(200, "POST", "/v1/signin/code/verify", map[string]any{"app_id": appID, "code_token": tok, "code": code}))
	if me := c.expect(200, "GET", "/v1/me", nil).json(t); me["email"] != email || me["email_verified"] != true {
		t.Fatalf("new account from a code: %v", me)
	}
	if amr := c.claims()["amr"].([]any); len(amr) != 1 || amr[0] != "email" {
		t.Fatalf("amr: %v", amr)
	}
	// Single use.
	if r := c.do("POST", "/v1/signin/code/verify", map[string]any{"app_id": appID, "code_token": tok, "code": code}); r.status != 401 {
		t.Fatalf("code reused: %d", r.status)
	}

	// Five wrong guesses end the token, even for the right code after.
	tok = c.expect(202, "POST", "/v1/signin/code", map[string]any{"app_id": appID, "email": email}).json(t)["code_token"].(string)
	code = e.emailedCode(email, 2)
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	for range 5 {
		if r := e.client().do("POST", "/v1/signin/code/verify", map[string]any{"app_id": appID, "code_token": tok, "code": wrong}); r.status != 401 {
			t.Fatalf("wrong code: %d", r.status)
		}
	}
	if r := e.client().do("POST", "/v1/signin/code/verify", map[string]any{"app_id": appID, "code_token": tok, "code": code}); r.status != 401 {
		t.Fatalf("right code after five wrong ones: %d", r.status)
	}
	if r := e.client().do("POST", "/v1/signin/code/verify", map[string]any{"app_id": appID, "code_token": "nonsense", "code": code}); r.status != 401 {
		t.Fatalf("unknown token: %d", r.status)
	}
}

func TestSMSSignInCodes(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	phone := "+23324" + strings.ReplaceAll(uuid.NewString(), "-", "")[:7]
	phone = phone[:4] + strings.Map(func(r rune) rune { return '0' + (r % 10) }, phone[4:])

	// An unknown number gets a token, but no text (no SMS pumping).
	e.client().expect(202, "POST", "/v1/signin/code", map[string]any{"app_id": appID, "phone": phone})
	e.settle()
	if n := e.textsTo(phone); n != 0 {
		t.Fatalf("%d texts to an unverified number", n)
	}
	if r := e.client().do("POST", "/v1/signin/code", map[string]any{"app_id": appID, "phone": "0241234567"}); r.status != 422 {
		t.Fatalf("not E.164: %d", r.status)
	}

	// The user adds and verifies the number.
	owner := e.client()
	email := owner.register(appID)
	owner.signIn(appID, email, goodPass)
	ptok := owner.expect(202, "POST", "/v1/me/phone", map[string]any{"phone": phone}).json(t)["code_token"].(string)
	me := owner.expect(200, "POST", "/v1/me/phone/verify", map[string]any{"code_token": ptok, "code": e.lastCode(phone)}).json(t)
	if me["phone"] != phone || me["phone_verified"] != true {
		t.Fatalf("verified phone: %v", me)
	}

	// Now SMS sign-in works.
	c := e.client()
	tok := c.expect(202, "POST", "/v1/signin/code", map[string]any{"app_id": appID, "phone": phone}).json(t)["code_token"].(string)
	c.adopt(c.expect(200, "POST", "/v1/signin/code/verify", map[string]any{"app_id": appID, "code_token": tok, "code": e.lastCode(phone)}))
	if amr := c.claims()["amr"].([]any); amr[0] != "sms" {
		t.Fatalf("amr: %v", amr)
	}
	if c.expect(200, "GET", "/v1/me", nil).json(t)["email"] != email {
		t.Fatal("signed in to the wrong account")
	}

	// A number belongs to one account.
	other := e.client()
	otherEmail := other.register(appID)
	other.signIn(appID, otherEmail, goodPass)
	otok := other.expect(202, "POST", "/v1/me/phone", map[string]any{"phone": phone}).json(t)["code_token"].(string)
	if r := other.do("POST", "/v1/me/phone/verify", map[string]any{"code_token": otok, "code": e.lastCode(phone)}); r.status != 409 {
		t.Fatalf("second account verified the same number: %d", r.status)
	}

	// Changing the number unverifies it: no more texts to either.
	owner.expect(200, "PATCH", "/v1/me", map[string]any{"phone": "+15550100999"})
	if me := owner.expect(200, "GET", "/v1/me", nil).json(t); me["phone_verified"] != false {
		t.Fatalf("changed number still verified: %v", me)
	}
	before := e.textsTo(phone)
	e.client().expect(202, "POST", "/v1/signin/code", map[string]any{"app_id": appID, "phone": phone})
	e.settle()
	if e.textsTo(phone) != before {
		t.Fatal("a text went to a number nobody has verified any more")
	}
}
