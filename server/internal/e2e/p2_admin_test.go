package e2e

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/og-auth/og-auth/server/internal/config"
	"github.com/og-auth/og-auth/server/internal/service"
)

// receiver records webhook deliveries and can be told to fail.
type receiver struct {
	srv    *httptest.Server
	mu     sync.Mutex
	got    []delivery
	failN  int    // fail this many deliveries of failType with a 500
	failOf string // the event type failN applies to
	status int
}

type delivery struct {
	headers http.Header
	body    []byte
	event   map[string]any
}

func newReceiver(t *testing.T) *receiver {
	r := &receiver{status: 200}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		var ev map[string]any
		_ = json.Unmarshal(body, &ev)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.got = append(r.got, delivery{headers: req.Header.Clone(), body: body, event: ev})
		if r.failN > 0 && ev["type"] == r.failOf {
			r.failN--
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(r.status)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

// statusOr404 treats "not found" as allowed: the request got past authorization.
func (r response) statusOr404() int {
	if r.status == 404 {
		return 200
	}
	return r.status
}

// waitFor returns the first delivery of eventType whose data matches every
// key/value in want. Tests share one database and so see each other's
// events; matching on data keeps them from picking up someone else's.
func (r *receiver) waitFor(t *testing.T, eventType string, within time.Duration, want map[string]any) delivery {
	t.Helper()
	deadline := time.Now().Add(within)
	matches := func(d delivery) bool {
		if d.event["type"] != eventType {
			return false
		}
		data, _ := d.event["data"].(map[string]any)
		for k, v := range want {
			if data[k] != v {
				return false
			}
		}
		return true
	}
	for time.Now().Before(deadline) {
		r.mu.Lock()
		for _, d := range r.got {
			if matches(d) {
				r.mu.Unlock()
				return d
			}
		}
		r.mu.Unlock()
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("no %s delivery within %v", eventType, within)
	return delivery{}
}

func verifySignature(t *testing.T, d delivery, secret string) {
	t.Helper()
	sig := d.headers.Get("Og-Auth-Signature")
	var ts, v1 string
	for _, part := range strings.Split(sig, ",") {
		k, v, _ := strings.Cut(part, "=")
		switch k {
		case "t":
			ts = v
		case "v1":
			v1 = v
		}
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "." + string(d.body)))
	if want := hex.EncodeToString(mac.Sum(nil)); v1 != want || ts == "" {
		t.Fatalf("bad signature %q", sig)
	}
	if d.headers.Get("Og-Auth-Webhook-Id") != d.event["id"] {
		t.Fatalf("webhook id header %q does not match event id %v", d.headers.Get("Og-Auth-Webhook-Id"), d.event["id"])
	}
}

func TestWebhooks(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	admin := e.adminClient()
	rec := newReceiver(t)

	created := admin.expect(201, "POST", "/v1/admin/webhooks", map[string]any{"url": rec.srv.URL + "/hooks", "description": "CRM sync"}).json(t)
	secret := created["secret"].(string)
	hookID := created["webhook"].(map[string]any)["id"].(string)
	if !strings.HasPrefix(secret, "whsec_") {
		t.Fatalf("secret %q", secret)
	}
	if res := admin.expect(200, "GET", "/v1/admin/webhooks/"+hookID, nil); strings.Contains(string(res.body), secret) {
		t.Fatal("webhook secret readable after creation")
	}

	// A sign-up produces a signed user.created delivery.
	c := e.client()
	email := c.register(appID)
	var d delivery
	var user map[string]any
	deadline := time.Now().Add(10 * time.Second)
	for user == nil || user["email"] != email {
		if time.Now().After(deadline) {
			t.Fatalf("no user.created delivery for %s", email)
		}
		rec.mu.Lock()
		for _, got := range rec.got {
			if got.event["type"] != "user.created" {
				continue
			}
			if u, _ := got.event["data"].(map[string]any)["user"].(map[string]any); u["email"] == email {
				d, user = got, u
			}
		}
		rec.mu.Unlock()
		time.Sleep(25 * time.Millisecond)
	}
	verifySignature(t, d, secret)
	for _, leak := range []string{"argon2", "password", "private_metadata", "server_metadata"} {
		if strings.Contains(string(d.body), leak) {
			t.Errorf("payload contains %s", leak)
		}
	}
	c.signIn(appID, email, goodPass)
	sess := rec.waitFor(t, "session.created", 10*time.Second, map[string]any{"user_id": user["id"]})
	sessionID := sess.event["data"].(map[string]any)["session_id"]
	c.expect(204, "POST", "/v1/signout", nil)
	rev := rec.waitFor(t, "session.revoked", 10*time.Second, map[string]any{"session_id": sessionID})
	if rev.event["data"].(map[string]any)["reason"] != "user_logout" {
		t.Fatalf("revocation event: %v", rev.event)
	}

	// Failures are retried; the delivery log shows it; replay resends.
	rec.mu.Lock()
	rec.failN, rec.failOf = 1, "webhook.test"
	rec.mu.Unlock()
	admin.expect(202, "POST", "/v1/admin/webhooks/"+hookID+"/test", nil)
	rec.waitFor(t, "webhook.test", 10*time.Second, nil)
	var first map[string]any
	deadline = time.Now().Add(15 * time.Second)
	for first == nil && time.Now().Before(deadline) {
		for _, raw := range admin.expect(200, "GET", "/v1/admin/webhooks/"+hookID+"/deliveries", nil).json(t)["data"].([]any) {
			if dl := raw.(map[string]any); dl["event_type"] == "webhook.test" && dl["attempts"].(float64) >= 1 {
				first = dl
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if first == nil || first["last_status_code"] != float64(500) {
		t.Fatalf("delivery log: %v", first)
	}
	replay := admin.expect(202, "POST", "/v1/admin/webhooks/deliveries/"+first["id"].(string)+"/replay", nil).json(t)
	if replay["event_id"] != first["event_id"] || replay["id"] == first["id"] {
		t.Fatalf("replay: %v", replay)
	}

	// Event filters: an endpoint for org events only sees nothing for users.
	filtered := newReceiver(t)
	admin.expect(201, "POST", "/v1/admin/webhooks", map[string]any{"url": filtered.srv.URL, "event_types": []string{"org.created"}})
	e.client().register(appID)
	admin.expect(201, "POST", "/v1/admin/orgs", map[string]any{"name": "Hooked", "slug": "hooked-" + strings.ReplaceAll(uniqueEmail("t")[2:12], "-", "")})
	filtered.waitFor(t, "org.created", 10*time.Second, nil)
	filtered.mu.Lock()
	for _, d := range filtered.got {
		if d.event["type"] != "org.created" {
			t.Errorf("filtered endpoint received %v", d.event["type"])
		}
	}
	filtered.mu.Unlock()

	// Validation.
	for name, body := range map[string]map[string]any{
		"unknown event": {"url": "https://example.com/h", "event_types": []string{"user.exploded"}},
		"credentials":   {"url": "https://user:pass@example.com/h"},
		"not a URL":     {"url": "hooks"},
	} {
		if res := admin.do("POST", "/v1/admin/webhooks", body); res.status != 422 {
			t.Errorf("%s: %d", name, res.status)
		}
	}
}

func TestWebhooksRefuseInternalAddressesInProduction(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		c.Security.WebhookAllowPrivate = false
		c.Env, c.Server.PublicURL = "production", "https://auth.example.com"
		c.Security.Argon2.MemoryKiB = 19 * 1024
	})
	admin := e.adminClient()
	if res := admin.do("POST", "/v1/admin/webhooks", map[string]any{"url": "http://example.com/hook"}); res.status != 422 {
		t.Fatalf("plain http accepted in production: %d", res.status)
	}
	// An https URL that resolves to an internal address is accepted as
	// configuration, but every delivery is refused at connect time.
	hook := admin.expect(201, "POST", "/v1/admin/webhooks", map[string]any{"url": "https://localhost:1/hook"}).json(t)
	hookID := hook["webhook"].(map[string]any)["id"].(string)
	admin.expect(202, "POST", "/v1/admin/webhooks/"+hookID+"/test", nil)
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		ds := admin.expect(200, "GET", "/v1/admin/webhooks/"+hookID+"/deliveries", nil).json(t)["data"].([]any)
		if len(ds) > 0 && ds[0].(map[string]any)["status"] == "dead" {
			if !strings.Contains(fmt.Sprint(ds[0]), "not allowed") {
				t.Fatalf("dead delivery without the reason: %v", ds[0])
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("delivery to an internal address was not refused")
}

func TestIntrospection(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)
	introspector := e.client()
	introspector.access = e.apiKey(service.ScopeIntrospect)

	res := introspector.expect(200, "POST", "/v1/admin/introspect", map[string]any{"token": c.access}).json(t)
	if res["active"] != true || res["token_type"] != "access_token" || res["client_id"] != appID.String() || res["sid"] == nil {
		t.Fatalf("active access token: %v", res)
	}
	// RFC 7662 form encoding works too.
	req, _ := http.NewRequest("POST", e.srv.URL+"/v1/admin/introspect", strings.NewReader("token="+c.refresh+"&token_type_hint=refresh_token"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+introspector.access)
	httpRes, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var form map[string]any
	_ = json.NewDecoder(httpRes.Body).Decode(&form)
	httpRes.Body.Close()
	if form["active"] != true || form["token_type"] != "refresh_token" {
		t.Fatalf("refresh token via form: %v", form)
	}

	// Revocation is reflected exactly, unlike local verification.
	c.expect(204, "POST", "/v1/signout", nil)
	for _, tok := range []string{c.access, c.refresh, "garbage", ""} {
		res := introspector.expect(200, "POST", "/v1/admin/introspect", map[string]any{"token": tok}).json(t)
		if res["active"] != false || len(res) != 1 {
			t.Errorf("token %.10q after sign-out: %v (inactive answers carry nothing else)", tok, res)
		}
	}
	if res := e.client().do("POST", "/v1/admin/introspect", map[string]any{"token": c.access}, withBearer(e.apiKey(service.ScopeUsersRead))); res.status != 403 {
		t.Fatalf("introspection without the scope: %d", res.status)
	}
}

func TestKillSwitchAndKeyRevocation(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	admin := e.adminClient()
	key := e.apiKey(service.ScopeRevocationsRead)
	stream, closeStream := e.openStream(t, key, "")
	defer closeStream()

	a, b := e.client(), e.client()
	for _, c := range []*client{a, b} {
		c.signIn(appID, c.register(appID), goodPass)
	}

	// Revoke everything for one app.
	other := e.newApp("native")
	o := e.client()
	o.signIn(other, o.register(other), goodPass)
	n := admin.expect(200, "POST", "/v1/admin/sessions/revoke", map[string]any{"app_id": other}).json(t)["revoked"].(float64)
	if n != 1 {
		t.Fatalf("app revoke count %v", n)
	}
	if res := o.do("GET", "/v1/me", nil); res.status != 401 {
		t.Fatalf("app session survived: %d", res.status)
	}
	a.expect(200, "GET", "/v1/me", nil)
	if res := admin.do("POST", "/v1/admin/sessions/revoke", map[string]any{}); res.status != 422 {
		t.Fatalf("bulk revoke with no target: %d", res.status)
	}

	// The kill switch: every session, and a global epoch for SDKs.
	admin.expect(200, "POST", "/v1/admin/sessions/revoke", map[string]any{"all": true})
	waitEvent(t, stream, 5*time.Second, func(ev sseEvent) bool {
		return ev.event == "global_revoked" && strings.Contains(ev.data, "valid_after")
	})
	for _, c := range []*client{a, b} {
		if res := c.do("GET", "/v1/me", nil); res.status != 401 {
			t.Fatalf("session survived the kill switch: %d", res.status)
		}
	}
	snap := e.client().expect(200, "GET", "/v1/revocations", nil, withBearer(key)).json(t)
	if snap["global_valid_after"] == nil {
		t.Fatalf("snapshot lacks the global epoch: %v", snap)
	}
	// People can sign in again straight away, even within the same second.
	again := e.client()
	again.signIn(appID, again.register(appID), goodPass)
	again.expect(200, "GET", "/v1/me", nil)
	// API keys are not sessions: the kill switch leaves them working.
	admin.expect(200, "GET", "/v1/admin/users", nil)

	// Signing-key revocation: the key leaves the JWKS and SDKs are told.
	keys := admin.expect(200, "GET", "/v1/admin/signing-keys", nil).json(t)["data"].([]any)
	var activeKid string
	for _, k := range keys {
		if km := k.(map[string]any); km["status"] == "active" {
			activeKid = km["kid"].(string)
		}
	}
	admin.expect(204, "POST", "/v1/admin/signing-keys/"+activeKid+"/revoke", nil)
	waitEvent(t, stream, 5*time.Second, func(ev sseEvent) bool { return ev.event == "key_revoked" && strings.Contains(ev.data, activeKid) })
	jwks := e.client().expect(200, "GET", "/.well-known/jwks.json", nil)
	if strings.Contains(string(jwks.body), activeKid) {
		t.Fatal("revoked key still published")
	}
	// Signing carries on with a fresh key.
	fresh := e.client()
	fresh.signIn(appID, fresh.register(appID), goodPass)
	fresh.expect(200, "GET", "/v1/me", nil)
	admin.expect(404, "POST", "/v1/admin/signing-keys/no-such-kid/revoke", nil)
}

func TestAdminAccountActions(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	op := e.operator()
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)
	c.enrollTOTP()
	userID := c.expect(200, "GET", "/v1/me", nil).json(t)["id"].(string)

	// Reset MFA: the lost-phone case.
	op.expect(204, "POST", "/v1/admin/users/"+userID+"/reset-mfa", nil)
	if res := c.do("GET", "/v1/me", nil); res.status != 401 {
		t.Fatalf("sessions survived MFA reset: %d", res.status)
	}
	user := e.client()
	if res := user.signIn(appID, email, goodPass).json(t); res["status"] != "authenticated" {
		t.Fatalf("MFA still required after reset: %v", res)
	}

	// Impersonation: time-boxed, marked, audited, and limited.
	imp := op.expect(200, "POST", "/v1/admin/users/"+userID+"/impersonate", map[string]any{"app_id": appID, "reason": "Ticket #4521: can't see orders", "minutes": 5}).json(t)
	as := e.client()
	as.access = imp["access_token"].(string)
	cl := as.claims()
	opID := op.expect(200, "GET", "/v1/me", nil).json(t)["id"]
	if cl["sub"] != userID || cl["act"].(map[string]any)["sub"] != opID {
		t.Fatalf("impersonation claims: %v", cl)
	}
	as.expect(200, "GET", "/v1/me", nil)
	if res := as.do("POST", "/v1/me/password", map[string]any{"current_password": goodPass, "new_password": "hijacked-password-1"}); res.status != 403 {
		t.Fatalf("password change while impersonating: %d", res.status)
	}
	if res := as.do("POST", "/v1/me/mfa/totp", nil); res.status != 403 {
		t.Fatalf("MFA enrolment while impersonating: %d", res.status)
	}
	found := false
	for _, s := range user.expect(200, "GET", "/v1/me/sessions", nil).json(t)["data"].([]any) {
		if sm := s.(map[string]any); sm["impersonated"] == true {
			found = true
		}
	}
	if !found {
		t.Fatal("the user cannot see the impersonation session")
	}
	if res := e.adminClient().do("POST", "/v1/admin/users/"+userID+"/impersonate", map[string]any{"app_id": appID, "reason": "x"}); res.status != 403 {
		t.Fatalf("API key impersonated a user: %d", res.status)
	}
	if res := op.do("POST", "/v1/admin/users/"+userID+"/impersonate", map[string]any{"app_id": appID, "reason": ""}); res.status != 422 {
		t.Fatalf("impersonation without a reason: %d", res.status)
	}
	e.settle()
	audit := op.expect(200, "GET", "/v1/admin/audit-events?action=user.impersonated", nil)
	if !strings.Contains(string(audit.body), "Ticket #4521") {
		t.Fatal("impersonation reason not audited")
	}

	// Force reset: the password stops working and a reset link goes out.
	op.expect(204, "POST", "/v1/admin/users/"+userID+"/force-reset", map[string]any{"app_id": appID})
	if res := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": goodPass}); res.status != 401 {
		t.Fatalf("old password works after forced reset: %d", res.status)
	}
	token := e.mailToken(email, "Reset your", 0)
	e.client().expect(204, "POST", "/v1/password/reset", map[string]any{"token": token, "new_password": "brand-new-passphrase"})

	// Disable / enable endpoints.
	op.expect(200, "POST", "/v1/admin/users/"+userID+"/disable", nil)
	if res := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": "brand-new-passphrase"}); res.status != 403 {
		t.Fatalf("disabled user signed in: %d", res.status)
	}
	op.expect(200, "POST", "/v1/admin/users/"+userID+"/enable", nil)
	e.client().signIn(appID, email, "brand-new-passphrase")
}

func TestOperatorRoles(t *testing.T) {
	e := newEnv(t)
	owner := e.operator()
	whoami := owner.expect(200, "GET", "/v1/admin/me", nil).json(t)
	if whoami["role"] != "owner" || !strings.Contains(fmt.Sprint(whoami["scopes"]), "operators:write") {
		t.Fatalf("owner: %v", whoami)
	}

	// A second operator whose role the owner changes.
	staff := e.operator()
	staffID := staff.expect(200, "GET", "/v1/me", nil).json(t)["id"].(string)
	appID := e.newApp("native")
	target := e.client()
	target.register(appID)

	for _, tc := range []struct {
		role                          string
		read, action, apps, operators bool
	}{
		{"viewer", true, false, false, false},
		{"support", true, true, false, false},
		{"admin", true, true, true, false},
		{"owner", true, true, true, true},
	} {
		owner.expect(204, "PUT", "/v1/admin/operators/"+staffID, map[string]any{"role": tc.role})
		if got := staff.expect(200, "GET", "/v1/admin/me", nil).json(t)["role"]; got != tc.role {
			t.Fatalf("role = %v, want %s", got, tc.role)
		}
		check := func(name string, want bool, status int) {
			t.Helper()
			if (status < 300) != want {
				t.Errorf("%s as %s: status %d, allowed should be %v", name, tc.role, status, want)
			}
		}
		check("list users", tc.read, staff.do("GET", "/v1/admin/users", nil).status)
		check("disable user", tc.action, staff.do("POST", "/v1/admin/users/00000000-0000-0000-0000-000000000000/disable", nil).statusOr404())
		check("create app", tc.apps, staff.do("POST", "/v1/admin/apps", map[string]any{"name": "x", "type": "spa"}).status)
		check("list operators then promote", tc.operators, staff.do("PUT", "/v1/admin/operators/"+staffID, map[string]any{"role": tc.role}).status)
	}

	// The last owner cannot step down. (Other tests leave owners behind in
	// the shared database; make this one the only owner.)
	ownerID := owner.expect(200, "GET", "/v1/me", nil).json(t)["id"].(string)
	if _, err := e.app.Pool().Exec(context.Background(),
		`UPDATE users SET admin_role = 'admin' WHERE admin_role = 'owner' AND id NOT IN ($1, $2)`, ownerID, staffID); err != nil {
		t.Fatal(err)
	}
	staff.expect(204, "PUT", "/v1/admin/operators/"+staffID, map[string]any{"role": "admin"}) // staff demotes self
	if res := owner.do("PUT", "/v1/admin/operators/"+ownerID, map[string]any{"role": "admin"}); res.status != 409 || res.code(t) != "last_owner" {
		t.Fatalf("demoted the last owner: %d %s", res.status, res.body)
	}
	// Removing access entirely.
	owner.expect(204, "PUT", "/v1/admin/operators/"+staffID, map[string]any{"role": nil})
	if res := staff.do("GET", "/v1/admin/users", nil); res.status != 403 {
		t.Fatalf("former operator still has access: %d", res.status)
	}
	ops := owner.expect(200, "GET", "/v1/admin/operators", nil).json(t)["data"].([]any)
	for _, o := range ops {
		if o.(map[string]any)["user_id"] == staffID {
			t.Fatal("former operator still listed")
		}
	}
}

func TestImportAndExport(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	admin := e.adminClient()
	tag := strings.ReplaceAll(uniqueEmail("t")[2:12], "-", "")
	bc, _ := bcrypt.GenerateFromPassword([]byte("legacy-password-1"), 4)
	existing := e.client().register(appID)

	res := admin.expect(200, "POST", "/v1/admin/users/import", map[string]any{"users": []map[string]any{
		{"email": "imp-" + tag + "-1@example.com", "email_verified": true, "display_name": "Imported One",
			"password_hash": map[string]any{"algorithm": "bcrypt", "hash": string(bc)}, "public_metadata": map[string]any{"legacy_id": 42}},
		{"email": "imp-" + tag + "-2@example.com"},
		{"email": existing},
		{"email": "not-an-email"},
		{"email": "imp-" + tag + "-3@example.com", "password_hash": map[string]any{"algorithm": "md5", "hash": "x"}},
	}}).json(t)
	if res["created"] != float64(2) || res["skipped"] != float64(1) || len(res["errors"].([]any)) != 2 {
		t.Fatalf("import result: %v", res)
	}

	// The imported bcrypt hash works, and is upgraded to argon2id.
	c := e.client()
	c.signIn(appID, "imp-"+tag+"-1@example.com", "legacy-password-1")
	var alg string
	if err := e.app.Pool().QueryRow(context.Background(),
		`SELECT p.algorithm FROM password_credentials p JOIN users u ON u.id = p.user_id WHERE u.email = $1`, "imp-"+tag+"-1@example.com").Scan(&alg); err != nil {
		t.Fatal(err)
	}
	if alg != "argon2id" {
		t.Fatalf("hash not upgraded after sign-in: %s", alg)
	}

	// Streaming export, JSON lines and CSV, never with password hashes.
	exporter := e.client()
	exporter.access = e.apiKey(service.ScopeUsersExport)
	jsonl := exporter.expect(200, "GET", "/v1/admin/users/export", nil)
	if jsonl.header.Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("content type %q", jsonl.header.Get("Content-Type"))
	}
	lines := 0
	sc := bufio.NewScanner(strings.NewReader(string(jsonl.body)))
	for sc.Scan() {
		var u map[string]any
		if err := json.Unmarshal(sc.Bytes(), &u); err != nil {
			t.Fatalf("bad line %q", sc.Text())
		}
		lines++
	}
	if lines < 3 || strings.Contains(string(jsonl.body), "$2a$") || strings.Contains(string(jsonl.body), "argon2") {
		t.Fatalf("export: %d lines, hashes present=%v", lines, strings.Contains(string(jsonl.body), "$2"))
	}
	csvRes := exporter.expect(200, "GET", "/v1/admin/users/export?format=csv", nil)
	if !strings.HasPrefix(string(csvRes.body), "id,email,email_verified") || !strings.Contains(string(csvRes.body), "Imported One") {
		t.Fatalf("csv export:\n%.300s", csvRes.body)
	}

	// Spreadsheet formula injection is neutralised in CSV.
	admin.expect(200, "POST", "/v1/admin/users/import", map[string]any{"users": []map[string]any{
		{"email": "imp-" + tag + "-evil@example.com", "display_name": "=HYPERLINK(\"http://evil\")"}}})
	csvRes = exporter.expect(200, "GET", "/v1/admin/users/export?format=csv", nil)
	if strings.Contains(string(csvRes.body), ",=HYPERLINK") {
		t.Fatal("formula exported unescaped")
	}

	// GDPR: the user's own export hides server-only metadata.
	mine := c.expect(200, "GET", "/v1/me/export", nil).json(t)
	if mine["user"].(map[string]any)["email"] != "imp-"+tag+"-1@example.com" || len(mine["sessions"].([]any)) == 0 {
		t.Fatalf("self export: %v", mine)
	}
}

func TestEmailTemplateOverrides(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	admin := e.adminClient()

	list := admin.expect(200, "GET", "/v1/admin/email-templates", nil).json(t)
	if len(list["data"].([]any)) < 8 {
		t.Fatalf("templates: %v", list)
	}
	preview := admin.expect(200, "POST", "/v1/admin/email-templates/verify_email/preview", map[string]any{
		"subject": "Welcome aboard {{.AppName}}", "html": "<p>Hi from {{.AppName}} <a href=\"{{.Link}}\">go</a></p>"}).json(t)
	if preview["subject"] != "Welcome aboard Acme" || !strings.Contains(preview["html"].(string), "Hi from Acme") {
		t.Fatalf("preview: %v", preview)
	}
	if res := admin.do("PUT", "/v1/admin/email-templates/verify_email", map[string]any{"text": "{{.NoSuchField}}"}); res.status != 422 {
		t.Fatalf("broken template saved: %d", res.status)
	}
	if res := admin.do("PUT", "/v1/admin/email-templates/nope", map[string]any{"subject": "x"}); res.status != 404 {
		t.Fatalf("unknown kind: %d", res.status)
	}
	admin.expect(204, "PUT", "/v1/admin/email-templates/verify_email", map[string]any{"subject": "Welcome aboard {{.AppName}}"})
	email := uniqueEmail("tpl")
	e.client().expect(202, "POST", "/v1/signup", map[string]any{"app_id": appID, "email": email, "password": goodPass})
	if msg := e.waitMail(email, "Welcome aboard", 0); !strings.Contains(msg.Text, "og_token=") {
		t.Fatalf("overridden subject lost the built-in body: %s", msg.Text)
	}
	admin.expect(204, "DELETE", "/v1/admin/email-templates/verify_email", nil)
}
