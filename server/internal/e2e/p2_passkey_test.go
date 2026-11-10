package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

var b64u = base64.RawURLEncoding

// authenticator is a software passkey: what a phone or security key does,
// minus the hardware.
type authenticator struct {
	t      *testing.T
	origin string
	rpID   string
	key    *ecdsa.PrivateKey
	credID []byte
	user   []byte
	count  uint32
	// userVerified sets the UV flag (biometric/PIN done).
	userVerified bool
}

func newAuthenticator(t *testing.T) *authenticator {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	return &authenticator{t: t, origin: "http://auth.test", rpID: "auth.test", key: key, credID: id, userVerified: true}
}

func (a *authenticator) flags(extra byte) byte {
	f := byte(0x01) | extra // user present
	if a.userVerified {
		f |= 0x04
	}
	return f
}

func (a *authenticator) clientData(typ, challenge string) []byte {
	raw, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": a.origin, "crossOrigin": false})
	return raw
}

// create answers navigator.credentials.create() options.
func (a *authenticator) create(options map[string]any) map[string]any {
	a.t.Helper()
	user := options["user"].(map[string]any)
	a.user, _ = b64u.DecodeString(strings.TrimRight(user["id"].(string), "="))
	enc, _ := cbor.CoreDetEncOptions().EncMode()
	cose, err := enc.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: a.key.X.FillBytes(make([]byte, 32)), -3: a.key.Y.FillBytes(make([]byte, 32))})
	if err != nil {
		a.t.Fatal(err)
	}
	rpHash := sha256.Sum256([]byte(a.rpID))
	authData := append(rpHash[:], a.flags(0x40)) // attested credential data present
	authData = binary.BigEndian.AppendUint32(authData, 0)
	authData = append(authData, make([]byte, 16)...) // AAGUID
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(a.credID)))
	authData = append(authData, a.credID...)
	authData = append(authData, cose...)
	att, err := enc.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": authData})
	if err != nil {
		a.t.Fatal(err)
	}
	return map[string]any{
		"id": b64u.EncodeToString(a.credID), "rawId": b64u.EncodeToString(a.credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64u.EncodeToString(a.clientData("webauthn.create", options["challenge"].(string))),
			"attestationObject": b64u.EncodeToString(att),
			"transports":        []string{"internal"},
		},
		"clientExtensionResults": map[string]any{},
	}
}

// get answers navigator.credentials.get() options.
func (a *authenticator) get(options map[string]any) map[string]any {
	a.t.Helper()
	a.count++
	rpHash := sha256.Sum256([]byte(a.rpID))
	authData := binary.BigEndian.AppendUint32(append(rpHash[:], a.flags(0)), a.count)
	cd := a.clientData("webauthn.get", options["challenge"].(string))
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, authData...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		a.t.Fatal(err)
	}
	return map[string]any{
		"id": b64u.EncodeToString(a.credID), "rawId": b64u.EncodeToString(a.credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON": b64u.EncodeToString(cd), "authenticatorData": b64u.EncodeToString(authData),
			"signature": b64u.EncodeToString(sig), "userHandle": b64u.EncodeToString(a.user),
		},
		"clientExtensionResults": map[string]any{},
	}
}

// registerPasskey adds a passkey to a signed-in client's account.
func (c *client) registerPasskey(a *authenticator) map[string]any {
	c.t.Helper()
	begin := c.expect(200, "POST", "/v1/webauthn/register/begin", map[string]any{"name": "Pixel 9"}).json(c.t)
	return c.expect(200, "POST", "/v1/webauthn/register/finish", map[string]any{
		"challenge_id": begin["challenge_id"], "credential": a.create(begin["options"].(map[string]any)),
	}).json(c.t)
}

func (c *client) passkeySignIn(appID any, a *authenticator) response {
	c.t.Helper()
	begin := c.expect(200, "POST", "/v1/webauthn/login/begin", map[string]any{"app_id": appID}, noAuth()).json(c.t)
	return c.do("POST", "/v1/webauthn/login/finish", map[string]any{
		"challenge_id": begin["challenge_id"], "credential": a.get(begin["options"].(map[string]any)),
	}, noAuth())
}

func TestPasskeys(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)
	key := newAuthenticator(t)

	reg := c.registerPasskey(key)
	if reg["factor"].(map[string]any)["type"] != "webauthn" || len(reg["recovery_codes"].([]any)) != 10 {
		t.Fatalf("registration: %v", reg)
	}
	// The same authenticator cannot be registered twice.
	begin := c.expect(200, "POST", "/v1/webauthn/register/begin", nil).json(t)
	if excl, _ := begin["options"].(map[string]any)["excludeCredentials"].([]any); len(excl) != 1 {
		t.Fatalf("excludeCredentials: %v", begin["options"])
	}

	// Passwordless sign-in: a user-verified passkey is two factors on its own.
	p := e.client()
	res := p.passkeySignIn(appID, key)
	if res.status != 200 || res.json(t)["status"] != "authenticated" {
		t.Fatalf("passkey sign-in: %d %s", res.status, res.body)
	}
	p.adopt(res)
	if cl := p.claims(); cl["acr"] != "aal2" || !strings.Contains(strings.Join(toStrings(cl["amr"]), ","), "hwk") {
		t.Fatalf("passkey claims: %v", cl)
	}
	if me := p.expect(200, "GET", "/v1/me", nil).json(t); me["email"] != email || me["mfa_enabled"] != true {
		t.Fatalf("/me: %v", me)
	}

	// A replayed assertion (same challenge) is refused.
	begin = e.client().expect(200, "POST", "/v1/webauthn/login/begin", map[string]any{"app_id": appID}).json(t)
	assertion := key.get(begin["options"].(map[string]any))
	e.client().expect(200, "POST", "/v1/webauthn/login/finish", map[string]any{"challenge_id": begin["challenge_id"], "credential": assertion})
	if res := e.client().do("POST", "/v1/webauthn/login/finish", map[string]any{"challenge_id": begin["challenge_id"], "credential": assertion}); res.status != 401 {
		t.Fatalf("replayed assertion: %d", res.status)
	}
	// A counter that goes backwards suggests a cloned key.
	clone := *key
	clone.count = 0
	if res := e.client().passkeySignIn(appID, &clone); res.status != 401 {
		t.Fatalf("cloned authenticator accepted: %d", res.status)
	}
	// An unknown authenticator, and one signing for another origin.
	if res := e.client().passkeySignIn(appID, newAuthenticator(t)); res.status != 401 {
		t.Fatalf("unregistered passkey: %d", res.status)
	}
	phish := *key
	phish.origin = "https://auth-test.evil.example"
	if res := e.client().passkeySignIn(appID, &phish); res.status != 401 {
		t.Fatalf("assertion from a phishing origin accepted: %d", res.status)
	}

	// Passkey as the second step of a password sign-in.
	m := e.client()
	mfa := m.expect(200, "POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": goodPass}).json(t)
	if mfa["status"] != "mfa_required" || !strings.Contains(strings.Join(toStrings(mfa["factors"]), ","), "webauthn") {
		t.Fatalf("password sign-in with a passkey on the account: %v", mfa)
	}
	ch := m.expect(200, "POST", "/v1/mfa/challenge/webauthn", map[string]any{"mfa_token": mfa["mfa_token"]}).json(t)
	m.adopt(m.expect(200, "POST", "/v1/mfa/challenge/verify", map[string]any{
		"mfa_token": mfa["mfa_token"], "method": "webauthn", "challenge_id": ch["challenge_id"], "credential": key.get(ch["options"].(map[string]any)),
	}))
	m.expect(200, "GET", "/v1/me", nil)

	// A passkey without user verification still needs another factor.
	weak := newAuthenticator(t)
	weak.userVerified = false
	c.signIn(appID, email, goodPass)
	c.registerPasskey(weak)
	if res := e.client().passkeySignIn(appID, weak).json(t); res["status"] != "mfa_required" {
		t.Fatalf("passkey without user verification skipped MFA: %v", res)
	}

	// Removing passkeys.
	factors := c.expect(200, "GET", "/v1/me/mfa", nil).json(t)["data"].([]any)
	for _, f := range factors {
		if fm := f.(map[string]any); fm["type"] == "webauthn" {
			c.expect(204, "DELETE", "/v1/me/mfa/"+fm["id"].(string), nil)
		}
	}
	if res := e.client().passkeySignIn(appID, key); res.status != 401 {
		t.Fatalf("removed passkey still signs in: %d", res.status)
	}
}

func TestNewDeviceAlert(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	home := e.client()
	email := home.register(appID)
	home.signIn(appID, email, goodPass)
	home.signIn(appID, email, goodPass) // same device and network: not news
	e.settle()
	if _, sent := e.mail.find(email, "New sign-in", 0); sent {
		t.Fatal("alert for a known device")
	}
	away := e.client()
	away.ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Gecko/20100101 Firefox/131.0"
	away.ip = "203.0.113.50"
	away.signIn(appID, email, goodPass)
	msg := e.waitMail(email, "New sign-in", 0)
	if !strings.Contains(msg.Text, "Firefox on Windows") || !strings.Contains(msg.Text, "203.0.113.50") {
		t.Fatalf("alert:\n%s", msg.Text)
	}
}
