package e2e

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// enrollTOTP turns MFA on for a signed-in client and returns the secret and
// recovery codes.
func (c *client) enrollTOTP() (secret string, recovery []string) {
	c.t.Helper()
	enroll := c.expect(201, "POST", "/v1/me/mfa/totp", map[string]any{"name": "Phone"}).json(c.t)
	secret = enroll["secret"].(string)
	confirm := c.expect(200, "POST", "/v1/me/mfa/totp/"+enroll["factor_id"].(string)+"/confirm",
		map[string]any{"code": c.e.totpCode(secret, c.e.now())}).json(c.t)
	for _, code := range confirm["recovery_codes"].([]any) {
		recovery = append(recovery, code.(string))
	}
	return secret, recovery
}

func (c *client) startMFASignIn(appID uuid.UUID, email string) string {
	c.t.Helper()
	res := c.expect(200, "POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": goodPass}, noAuth()).json(c.t)
	if res["status"] != "mfa_required" || res["access_token"] != nil {
		c.t.Fatalf("expected an MFA challenge, got %v", res)
	}
	return res["mfa_token"].(string)
}

func TestTOTPEnrollmentAndSignIn(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)

	enroll := c.expect(201, "POST", "/v1/me/mfa/totp", map[string]any{"name": "Phone"}).json(t)
	secret, factorID := enroll["secret"].(string), enroll["factor_id"].(string)
	uri := enroll["otpauth_uri"].(string)
	if !strings.HasPrefix(uri, "otpauth://totp/") || !strings.Contains(uri, "secret="+secret) || !strings.Contains(uri, "issuer=auth.test") {
		t.Fatalf("otpauth uri: %s", uri)
	}

	// Until confirmed, the factor protects nothing and sign-in is unchanged.
	if me := c.expect(200, "GET", "/v1/me", nil).json(t); me["mfa_enabled"] != false {
		t.Fatal("unconfirmed factor counts as MFA")
	}
	e.client().signIn(appID, email, goodPass)

	if res := c.do("POST", "/v1/me/mfa/totp/"+factorID+"/confirm", map[string]any{"code": "000000"}); res.status != 400 {
		t.Fatalf("wrong confirmation code: %d", res.status)
	}
	confirm := c.expect(200, "POST", "/v1/me/mfa/totp/"+factorID+"/confirm", map[string]any{"code": e.totpCode(secret, e.now())}).json(t)
	codes := confirm["recovery_codes"].([]any)
	if len(codes) != 10 || len(codes[0].(string)) != 19 {
		t.Fatalf("recovery codes: %v", codes)
	}
	if res := c.expect(200, "GET", "/v1/me/mfa", nil); strings.Contains(string(res.body), secret) || strings.Contains(string(res.body), codes[0].(string)) {
		t.Fatal("factor list exposes secrets")
	}
	e.waitMail(email, "Two-step verification changed", 0)

	// From now on a password alone is not enough.
	phone := e.client()
	mfaToken := phone.startMFASignIn(appID, email)
	if res := phone.do("GET", "/v1/me", nil, withBearer(mfaToken)); res.status != 401 {
		t.Fatalf("mfa_token works as an access token: %d", res.status)
	}
	if res := phone.do("POST", "/v1/mfa/challenge/verify", map[string]any{"mfa_token": mfaToken, "method": "totp", "code": "123456"}); res.status != 401 || res.code(t) != "invalid_mfa_code" {
		t.Fatalf("wrong code: %d %s", res.status, res.body)
	}
	// The confirmation consumed the current code; wait for the next period.
	e.advance(30 * time.Second)
	code := e.totpCode(secret, e.now())
	phone.adopt(phone.expect(200, "POST", "/v1/mfa/challenge/verify", map[string]any{"mfa_token": mfaToken, "method": "totp", "code": code}))
	phone.expect(200, "GET", "/v1/me", nil)
	sessions := phone.expect(200, "GET", "/v1/me/sessions", nil).json(t)["data"].([]any)
	for _, s := range sessions {
		if sess := s.(map[string]any); sess["current"] == true && !strings.Contains(strings.Join(toStrings(sess["amr"]), ","), "mfa") {
			t.Fatalf("session amr lacks mfa: %v", sess["amr"])
		}
	}

	// The challenge is single-use, and so is the code.
	if res := phone.do("POST", "/v1/mfa/challenge/verify", map[string]any{"mfa_token": mfaToken, "method": "totp", "code": code}, noAuth()); res.status != 401 {
		t.Fatalf("mfa_token reused: %d", res.status)
	}
	replay := e.client()
	if res := replay.do("POST", "/v1/mfa/challenge/verify", map[string]any{"mfa_token": replay.startMFASignIn(appID, email), "method": "totp", "code": code}); res.status != 401 {
		t.Fatalf("TOTP code replayed in the same period: %d", res.status)
	}
}

func toStrings(v any) []string {
	var out []string
	for _, x := range v.([]any) {
		out = append(out, x.(string))
	}
	return out
}

func TestTOTPToleratesOnePeriodOfClockSkew(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)
	secret, _ := c.enrollTOTP()
	e.advance(2 * time.Minute)

	for name, tc := range map[string]struct {
		drift time.Duration
		want  int
	}{"one period slow": {-30 * time.Second, 200}, "two periods slow": {-60 * time.Second, 401}, "two periods fast": {60 * time.Second, 401}} {
		d := e.client()
		token := d.startMFASignIn(appID, email)
		res := d.do("POST", "/v1/mfa/challenge/verify", map[string]any{"mfa_token": token, "method": "totp", "code": e.totpCode(secret, e.now().Add(tc.drift))})
		if res.status != tc.want {
			t.Errorf("%s: status %d, want %d", name, res.status, tc.want)
		}
		e.advance(2 * time.Minute) // fresh periods for the next case
	}
}

func TestRecoveryCodes(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)
	_, codes := c.enrollTOTP()

	lost := e.client()
	token := lost.startMFASignIn(appID, email)
	// Users type codes however they like: case and separators don't matter.
	typed := strings.ToUpper(strings.ReplaceAll(codes[0], "-", " "))
	lost.adopt(lost.expect(200, "POST", "/v1/mfa/challenge/verify", map[string]any{"mfa_token": token, "method": "recovery_code", "code": typed}))
	lost.expect(200, "GET", "/v1/me", nil)

	// Each code works once.
	again := e.client()
	if res := again.do("POST", "/v1/mfa/challenge/verify", map[string]any{"mfa_token": again.startMFASignIn(appID, email), "method": "recovery_code", "code": codes[0]}); res.status != 401 {
		t.Fatalf("recovery code reused: %d", res.status)
	}

	// Regenerating invalidates the old set.
	fresh := c.expect(200, "POST", "/v1/me/mfa/recovery-codes", nil).json(t)["recovery_codes"].([]any)
	if len(fresh) != 10 || fresh[0] == codes[1] {
		t.Fatalf("regenerated codes: %v", fresh)
	}
	old := e.client()
	if res := old.do("POST", "/v1/mfa/challenge/verify", map[string]any{"mfa_token": old.startMFASignIn(appID, email), "method": "recovery_code", "code": codes[1]}); res.status != 401 {
		t.Fatalf("old recovery code still valid after regeneration: %d", res.status)
	}
	ok := e.client()
	ok.expect(200, "POST", "/v1/mfa/challenge/verify", map[string]any{"mfa_token": ok.startMFASignIn(appID, email), "method": "recovery_code", "code": fresh[0]})
}

func TestMFAChallengeAttemptBudget(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)
	secret, _ := c.enrollTOTP()
	e.advance(time.Minute)

	attacker := e.client()
	token := attacker.startMFASignIn(appID, email)
	for i := range 5 {
		if res := attacker.do("POST", "/v1/mfa/challenge/verify", map[string]any{"mfa_token": token, "method": "totp", "code": "00000" + string(rune('0'+i))}); res.status != 401 {
			t.Fatalf("guess %d: %d", i+1, res.status)
		}
	}
	// The budget is spent: even the right code is refused on this challenge.
	if res := attacker.do("POST", "/v1/mfa/challenge/verify", map[string]any{"mfa_token": token, "method": "totp", "code": e.totpCode(secret, e.now())}); res.status != 401 {
		t.Fatalf("challenge still usable after 5 wrong guesses: %d", res.status)
	}
}

func TestRemovingMFA(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c, other := e.client(), e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)
	other.signIn(appID, email, goodPass)
	c.enrollTOTP()

	factors := c.expect(200, "GET", "/v1/me/mfa", nil).json(t)["data"].([]any)
	if len(factors) != 2 {
		t.Fatalf("want a TOTP factor and recovery codes, got %v", factors)
	}
	var totpID, recoveryID string
	for _, f := range factors {
		if fm := f.(map[string]any); fm["type"] == "totp" {
			totpID = fm["id"].(string)
		} else {
			recoveryID = fm["id"].(string)
		}
	}
	c.expect(404, "DELETE", "/v1/me/mfa/"+recoveryID, nil)

	// Someone else cannot remove my factor.
	stranger := e.client()
	strangerEmail := stranger.register(appID)
	stranger.signIn(appID, strangerEmail, goodPass)
	stranger.expect(404, "DELETE", "/v1/me/mfa/"+totpID, nil)

	c.expect(204, "DELETE", "/v1/me/mfa/"+totpID, nil)
	if left := c.expect(200, "GET", "/v1/me/mfa", nil).json(t)["data"].([]any); len(left) != 0 {
		t.Fatalf("recovery codes outlived the last authenticator: %v", left)
	}
	// Other devices are signed out (REV-3); this one stays.
	if res := other.do("GET", "/v1/me", nil); res.status != 401 {
		t.Fatalf("other session survived MFA removal: %d", res.status)
	}
	e.client().signIn(appID, email, goodPass) // password alone works again
	e.waitMail(email, "Two-step verification changed", 1)
}
