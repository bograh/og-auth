package e2e

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/config"
	"github.com/og-auth/og-auth/server/internal/service"
)

func appUUID(s string) (uuid.UUID, error) { return uuid.Parse(s) }

// apiKey creates an API key with the given scopes and returns the secret.
func (e *env) apiKey(scopes ...string) string {
	e.t.Helper()
	_, key, err := e.svc.AdminCreateAPIKey(context.Background(), service.RequestMeta{}, service.Actor{Type: "system"}, "test "+uniqueEmail("k"), scopes, nil)
	if err != nil {
		e.t.Fatalf("create api key: %v", err)
	}
	return key
}

// adminClient returns a client authenticated with an all-scopes API key.
func (e *env) adminClient() *client {
	c := e.client()
	c.access = e.apiKey(service.AllScopes...)
	return c
}

func TestSessionListAndRevocation(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	laptop, phone, tablet := e.client(), e.client(), e.client()
	phone.ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
	email := laptop.register(appID)
	for _, c := range []*client{laptop, phone, tablet} {
		c.signIn(appID, email, goodPass)
	}

	list := laptop.expect(200, "GET", "/v1/me/sessions", nil).json(t)["data"].([]any)
	if len(list) != 3 {
		t.Fatalf("want 3 sessions, got %d", len(list))
	}
	var phoneSID string
	current := 0
	for _, s := range list {
		sess := s.(map[string]any)
		if sess["current"] == true {
			current++
		}
		if sess["device_label"] == "Safari on iOS" {
			phoneSID = sess["id"].(string)
		}
	}
	if current != 1 || phoneSID == "" {
		t.Fatalf("current=%d phone session found=%v", current, phoneSID != "")
	}

	// "Sign out this device" for the lost phone.
	laptop.expect(204, "DELETE", "/v1/me/sessions/"+phoneSID, nil)
	if res := phone.do("GET", "/v1/me", nil); res.status != 401 {
		t.Fatalf("revoked phone still authenticated: %d", res.status)
	}
	if res := phone.do("POST", "/v1/token/refresh", map[string]any{"refresh_token": phone.refresh}, noAuth()); res.status != 401 {
		t.Fatalf("revoked phone can refresh: %d", res.status)
	}
	laptop.expect(204, "DELETE", "/v1/me/sessions/"+phoneSID, nil) // idempotent

	// Another user cannot see or revoke my sessions.
	stranger := e.client()
	strangerEmail := stranger.register(appID)
	stranger.signIn(appID, strangerEmail, goodPass)
	laptopSID := laptop.signInSessionID()
	stranger.expect(404, "DELETE", "/v1/me/sessions/"+laptopSID, nil)
	laptop.expect(200, "GET", "/v1/me", nil)

	// "Sign out everywhere else".
	laptop.expect(204, "DELETE", "/v1/me/sessions?except=current", nil)
	laptop.expect(200, "GET", "/v1/me", nil)
	if res := tablet.do("GET", "/v1/me", nil); res.status != 401 {
		t.Fatalf("tablet survived sign-out-everywhere-else: %d", res.status)
	}
	// "Sign out everywhere".
	laptop.expect(204, "DELETE", "/v1/me/sessions", nil)
	if res := laptop.do("GET", "/v1/me", nil); res.status != 401 {
		t.Fatalf("current session survived sign-out-everywhere: %d", res.status)
	}
}

// signInSessionID returns the client's current session ID.
func (c *client) signInSessionID() string {
	c.t.Helper()
	for _, s := range c.expect(200, "GET", "/v1/me/sessions", nil).json(c.t)["data"].([]any) {
		if sess := s.(map[string]any); sess["current"] == true {
			return sess["id"].(string)
		}
	}
	c.t.Fatal("no current session")
	return ""
}

type sseEvent struct{ id, event, data string }

// openStream connects to the revocation SSE stream and returns its events.
func (e *env) openStream(t *testing.T, key string, lastEventID string) (<-chan sseEvent, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", e.srv.URL+"/v1/revocations/stream", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "text/event-stream" {
		cancel()
		t.Fatalf("stream: status %d content-type %q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	out := make(chan sseEvent, 64)
	go func() {
		defer close(out)
		defer res.Body.Close()
		sc := bufio.NewScanner(res.Body)
		var ev sseEvent
		for sc.Scan() {
			line := sc.Text()
			switch {
			case strings.HasPrefix(line, "id: "):
				ev.id = line[4:]
			case strings.HasPrefix(line, "event: "):
				ev.event = line[7:]
			case strings.HasPrefix(line, "data: "):
				ev.data = line[6:]
			case line == "" && ev.event != "":
				out <- ev
				ev = sseEvent{}
			}
		}
	}()
	return out, cancel
}

func waitEvent(t *testing.T, ch <-chan sseEvent, within time.Duration, match func(sseEvent) bool) sseEvent {
	t.Helper()
	timeout := time.After(within)
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				t.Fatal("stream closed")
			}
			if match(ev) {
				return ev
			}
		case <-timeout:
			t.Fatalf("no matching event within %v", within)
		}
	}
}

func TestRevocationFeedReachesSDKsWithinBudget(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	key := e.apiKey(service.ScopeRevocationsRead)
	admin := e.adminClient()
	user := e.client()
	email := user.register(appID)
	user.signIn(appID, email, goodPass)
	sid := user.signInSessionID()

	// The feed needs the revocations:read scope and nothing more.
	if res := e.client().do("GET", "/v1/revocations", nil); res.status != 401 {
		t.Fatalf("unauthenticated snapshot: %d", res.status)
	}
	if res := e.client().do("GET", "/v1/revocations", nil, withBearer(e.apiKey(service.ScopeUsersRead))); res.status != 403 || res.code(t) != "insufficient_scope" {
		t.Fatalf("wrong-scope snapshot: %d %s", res.status, res.body)
	}
	if res := e.client().do("GET", "/v1/revocations", nil, withBearer(user.access)); res.status != 403 {
		t.Fatalf("end-user token read the revocation feed: %d", res.status)
	}
	if res := e.client().do("GET", "/v1/admin/users", nil, withBearer(key)); res.status != 403 {
		t.Fatalf("revocations-only key used the admin API: %d", res.status)
	}

	stream, closeStream := e.openStream(t, key, "")
	defer closeStream()

	// REV-5: a single-session revocation reaches a connected SDK in < 5 s.
	start := time.Now()
	admin.expect(204, "DELETE", "/v1/admin/sessions/"+sid, nil)
	ev := waitEvent(t, stream, 5*time.Second, func(ev sseEvent) bool { return ev.event == "session_revoked" && strings.Contains(ev.data, sid) })
	if d := time.Since(start); d > time.Second {
		t.Errorf("propagation took %v; p50 target is < 1 s", d)
	}
	if !strings.Contains(ev.data, `"reason":"admin"`) || ev.id == "" {
		t.Errorf("event: %+v", ev)
	}

	// Revoking all of a user's sessions is one user-level event.
	user.signIn(appID, email, goodPass)
	userID := user.expect(200, "GET", "/v1/me", nil).json(t)["id"].(string)
	admin.expect(204, "DELETE", "/v1/admin/users/"+userID+"/sessions", nil)
	uev := waitEvent(t, stream, 5*time.Second, func(ev sseEvent) bool { return ev.event == "user_revoked" && strings.Contains(ev.data, userID) })
	if !strings.Contains(uev.data, "tokens_valid_after") {
		t.Errorf("user event: %+v", uev)
	}
	if res := user.do("GET", "/v1/me", nil); res.status != 401 {
		t.Fatalf("user still authenticated: %d", res.status)
	}

	// An SDK that starts (or reconnects) later gets the same facts from the snapshot.
	snap := e.client().expect(200, "GET", "/v1/revocations", nil, withBearer(key)).json(t)
	if !strings.Contains(fmt.Sprint(snap["sessions"]), sid) || !strings.Contains(fmt.Sprint(snap["users"]), userID) || snap["access_token_ttl"].(float64) < 600 {
		t.Fatalf("snapshot incomplete: %v", snap)
	}
	late, closeLate := e.openStream(t, key, "")
	defer closeLate()
	waitEvent(t, late, 5*time.Second, func(ev sseEvent) bool { return ev.event == "session_revoked" && strings.Contains(ev.data, sid) })

	// Resuming from the last seen event does not replay older ones.
	resumed, closeResumed := e.openStream(t, key, uev.id)
	defer closeResumed()
	select {
	case ev := <-resumed:
		if strings.Contains(ev.data, sid) {
			t.Fatalf("resume replayed an event from before Last-Event-ID: %+v", ev)
		}
	case <-time.After(500 * time.Millisecond):
	}
}

func TestAdminAPIAuthorisation(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	user := e.client()
	email := user.register(appID)
	user.signIn(appID, email, goodPass)

	// End users and anonymous callers are kept out.
	if res := e.client().do("GET", "/v1/admin/users", nil); res.status != 401 {
		t.Fatalf("anonymous: %d", res.status)
	}
	if res := user.do("GET", "/v1/admin/users", nil); res.status != 403 || res.code(t) != "forbidden" {
		t.Fatalf("ordinary user: %d %s", res.status, res.body)
	}
	for _, bad := range []string{"ogk_000000000000_wrongsecretwrongsecretwrongsecretwrongsecret", "ogk_garbage", "not-a-token"} {
		if res := e.client().do("GET", "/v1/admin/users", nil, withBearer(bad)); res.status != 401 {
			t.Errorf("bad credential %q: %d", bad, res.status)
		}
	}

	// Scopes are enforced per operation.
	reader := e.client()
	reader.access = e.apiKey(service.ScopeUsersRead)
	reader.expect(200, "GET", "/v1/admin/users", nil)
	if res := reader.do("POST", "/v1/admin/users", map[string]any{"email": uniqueEmail("x")}); res.status != 403 {
		t.Fatalf("read-only key created a user: %d", res.status)
	}
	if res := reader.do("GET", "/v1/admin/apps", nil); res.status != 403 {
		t.Fatalf("users key listed apps: %d", res.status)
	}

	// An operator must have signed in with MFA (SEC-15).
	opEmail := uniqueEmail("operator")
	if _, err := e.svc.CreateAdmin(context.Background(), opEmail, goodPass); err != nil {
		t.Fatal(err)
	}
	op := e.client()
	op.signIn(service.DashboardAppID, opEmail, goodPass)
	if res := op.do("GET", "/v1/admin/users", nil); res.status != 403 || res.code(t) != "mfa_required" {
		t.Fatalf("operator without MFA: %d %s", res.status, res.body)
	}
	secret, _ := op.enrollTOTP()
	// Enrolling proves possession, so the session now qualifies once refreshed.
	op.expect(200, "GET", "/v1/admin/users", nil)

	// A later sign-in goes through the MFA challenge and also qualifies.
	e.advance(time.Minute)
	op2 := e.client()
	token := op2.startMFASignIn(service.DashboardAppID, opEmail)
	op2.adopt(op2.expect(200, "POST", "/v1/mfa/challenge/verify", map[string]any{"mfa_token": token, "method": "totp", "code": e.totpCode(secret, e.now())}))
	op2.expect(200, "GET", "/v1/admin/audit-events", nil)
}

func TestAPIKeyLifecycle(t *testing.T) {
	e := newEnv(t)
	admin := e.adminClient()

	created := admin.expect(201, "POST", "/v1/admin/api-keys", map[string]any{"name": "ci", "scopes": []string{"users:read", "sessions:read"}})
	body := created.json(t)
	secret := body["key"].(string)
	meta := body["api_key"].(map[string]any)
	id := meta["id"].(string)
	if !strings.HasPrefix(secret, "ogk_"+meta["prefix"].(string)+"_") || created.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("created key: %v", body)
	}
	// The secret is shown once: never again in list or get.
	for _, path := range []string{"/v1/admin/api-keys", "/v1/admin/api-keys/" + id} {
		if res := admin.expect(200, "GET", path, nil); strings.Contains(string(res.body), strings.TrimPrefix(secret, "ogk_"+meta["prefix"].(string)+"_")) || strings.Contains(string(res.body), "key_hash") {
			t.Fatalf("%s exposes key material", path)
		}
	}

	ci := e.client()
	ci.access = secret
	ci.expect(200, "GET", "/v1/admin/users", nil)
	if got := admin.expect(200, "GET", "/v1/admin/api-keys/"+id, nil).json(t); got["last_used_at"] == nil {
		t.Error("last_used_at not tracked")
	}

	// A key cannot mint a more powerful key.
	limited := e.client()
	limited.access = e.apiKey(service.ScopeAPIKeysWrite)
	if res := limited.do("POST", "/v1/admin/api-keys", map[string]any{"name": "escalate", "scopes": []string{"users:write"}}); res.status != 403 {
		t.Fatalf("scope escalation: %d %s", res.status, res.body)
	}
	if res := admin.do("POST", "/v1/admin/api-keys", map[string]any{"name": "x", "scopes": []string{"root:everything"}}); res.status != 422 {
		t.Fatalf("unknown scope: %d", res.status)
	}

	// Expiry and revocation.
	exp := admin.expect(201, "POST", "/v1/admin/api-keys", map[string]any{"name": "temp", "scopes": []string{"users:read"}, "expires_at": e.now().Add(time.Hour)}).json(t)
	temp := e.client()
	temp.access = exp["key"].(string)
	temp.expect(200, "GET", "/v1/admin/users", nil)
	e.advance(time.Hour + time.Second)
	if res := temp.do("GET", "/v1/admin/users", nil); res.status != 401 {
		t.Fatalf("expired key accepted: %d", res.status)
	}
	admin.expect(204, "DELETE", "/v1/admin/api-keys/"+id, nil)
	if res := ci.do("GET", "/v1/admin/users", nil); res.status != 401 {
		t.Fatalf("revoked key accepted: %d", res.status)
	}
	admin.expect(204, "DELETE", "/v1/admin/api-keys/"+id, nil)
	admin.expect(404, "DELETE", "/v1/admin/api-keys/00000000-0000-0000-0000-000000000000", nil)
}

func TestAdminUsers(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	admin := e.adminClient()
	tag := strings.ReplaceAll(uniqueEmail("t")[2:12], "-", "")

	// Create, with every metadata tier.
	email := "adm-" + tag + "-a@example.com"
	created := admin.expect(201, "POST", "/v1/admin/users", map[string]any{
		"email": email, "password": goodPass, "email_verified": true, "display_name": "Kofi",
		"public_metadata": map[string]any{"plan": "pro"}, "private_metadata": map[string]any{"crm": 42}, "server_metadata": map[string]any{"risk": "low"},
	}).json(t)
	id := created["id"].(string)
	if created["status"] != "active" || created["email_verified"] != true || fmt.Sprint(created["server_metadata"]) != "map[risk:low]" {
		t.Fatalf("created: %v", created)
	}
	if res := admin.do("POST", "/v1/admin/users", map[string]any{"email": strings.ToUpper(email)}); res.status != 409 || res.code(t) != "email_taken" {
		t.Fatalf("duplicate (case-insensitive): %d %s", res.status, res.body)
	}
	if res := admin.do("POST", "/v1/admin/users", map[string]any{"email": uniqueEmail("m"), "public_metadata": []int{1}}); res.status != 422 {
		t.Fatalf("non-object metadata: %d", res.status)
	}

	// The user sees only the public tier.
	user := e.client()
	user.signIn(appID, email, goodPass)
	me := user.expect(200, "GET", "/v1/me", nil)
	if !strings.Contains(string(me.body), `"plan":"pro"`) || strings.Contains(string(me.body), "crm") || strings.Contains(string(me.body), "risk") {
		t.Fatalf("/me metadata exposure: %s", me.body)
	}

	// Search by email prefix and by ID; filter by status; paginate.
	for i := range 3 {
		admin.expect(201, "POST", "/v1/admin/users", map[string]any{"email": fmt.Sprintf("adm-%s-p%d@example.com", tag, i)})
	}
	found := admin.expect(200, "GET", "/v1/admin/users?q=ADM-"+tag, nil).json(t)["data"].([]any)
	if len(found) != 4 {
		t.Fatalf("prefix search found %d, want 4", len(found))
	}
	if byID := admin.expect(200, "GET", "/v1/admin/users?q="+id, nil).json(t)["data"].([]any); len(byID) != 1 {
		t.Fatalf("id search found %d", len(byID))
	}
	// LIKE wildcards in the query are literal, not patterns.
	if wild := admin.expect(200, "GET", "/v1/admin/users?q=%25"+tag, nil).json(t)["data"].([]any); len(wild) != 0 {
		t.Fatalf("%% treated as a wildcard: %d results", len(wild))
	}
	if unv := admin.expect(200, "GET", "/v1/admin/users?status=unverified&q=adm-"+tag, nil).json(t)["data"].([]any); len(unv) != 3 {
		t.Fatalf("status filter found %d, want 3", len(unv))
	}
	seen := map[string]bool{}
	cursor := ""
	for page := 0; page < 5; page++ {
		res := admin.expect(200, "GET", "/v1/admin/users?limit=3&q=adm-"+tag+cursor, nil).json(t)
		for _, u := range res["data"].([]any) {
			uid := u.(map[string]any)["id"].(string)
			if seen[uid] {
				t.Fatalf("user %s appeared on two pages", uid)
			}
			seen[uid] = true
		}
		next, _ := res["next_cursor"].(string)
		if next == "" {
			break
		}
		cursor = "&cursor=" + next
	}
	if len(seen) != 4 {
		t.Fatalf("pagination returned %d users, want 4", len(seen))
	}
	if res := admin.do("GET", "/v1/admin/users?cursor=garbage", nil); res.status != 400 {
		t.Fatalf("bad cursor: %d", res.status)
	}

	// Update: profile, metadata; then disabling revokes sessions (REV-3).
	upd := admin.expect(200, "PATCH", "/v1/admin/users/"+id, map[string]any{"display_name": nil, "private_metadata": map[string]any{"crm": 43}}).json(t)
	if _, has := upd["display_name"]; has || fmt.Sprint(upd["private_metadata"]) != "map[crm:43]" || fmt.Sprint(upd["public_metadata"]) != "map[plan:pro]" {
		t.Fatalf("update: %v", upd)
	}
	detail := admin.expect(200, "GET", "/v1/admin/users/"+id, nil).json(t)
	if ids := detail["identities"].([]any); len(ids) != 1 || ids[0].(map[string]any)["provider"] != "password" {
		t.Fatalf("identities: %v", detail["identities"])
	}
	if strings.Contains(fmt.Sprint(detail), "argon2") {
		t.Fatal("admin user view exposes the password hash")
	}
	sessions := admin.expect(200, "GET", "/v1/admin/users/"+id+"/sessions", nil).json(t)["data"].([]any)
	if len(sessions) != 1 {
		t.Fatalf("admin session list: %v", sessions)
	}

	admin.expect(200, "PATCH", "/v1/admin/users/"+id, map[string]any{"status": "disabled"})
	if res := user.do("GET", "/v1/me", nil); res.status != 401 {
		t.Fatalf("disabled user still authenticated: %d", res.status)
	}
	if res := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": goodPass}); res.status != 403 || res.code(t) != "account_disabled" {
		t.Fatalf("disabled user sign-in: %d %s", res.status, res.body)
	}
	if all := admin.expect(200, "GET", "/v1/admin/users/"+id+"/sessions?include_revoked=true", nil).json(t)["data"].([]any); len(all) != 1 || all[0].(map[string]any)["revoked_reason"] != "admin" {
		t.Fatalf("revoked sessions: %v", all)
	}
	admin.expect(200, "PATCH", "/v1/admin/users/"+id, map[string]any{"status": "active"})
	user.signIn(appID, email, goodPass)

	// Soft delete, then erasure.
	admin.expect(204, "DELETE", "/v1/admin/users/"+id, nil)
	if res := user.do("GET", "/v1/me", nil); res.status != 401 {
		t.Fatalf("deleted user still authenticated: %d", res.status)
	}
	if gone := admin.expect(200, "GET", "/v1/admin/users/"+id, nil).json(t); gone["status"] != "deleted" || gone["email"] != email {
		t.Fatalf("soft-deleted user: %v", gone)
	}
	admin.expect(204, "DELETE", "/v1/admin/users/"+id+"?hard=true", nil)
	erased := admin.expect(200, "GET", "/v1/admin/users/"+id, nil)
	if strings.Contains(string(erased.body), email) || strings.Contains(string(erased.body), "plan") || strings.Contains(string(erased.body), "crm") {
		t.Fatalf("personal data survived erasure: %s", erased.body)
	}
	admin.expect(404, "GET", "/v1/admin/users/00000000-0000-0000-0000-000000000000", nil)
}

func TestAdminAppsAndProviders(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		c.Env = "production"
		c.Server.PublicURL = "https://auth.example.com"
		c.Security.Argon2.MemoryKiB = 19 * 1024
	})
	admin := e.adminClient()

	app := admin.expect(201, "POST", "/v1/admin/apps", map[string]any{
		"name": "Shop", "type": "spa", "redirect_uris": []string{"https://shop.example.com/cb", "http://localhost:5173/cb"},
		"allowed_origins": []string{"https://shop.example.com"}, "token_settings": map[string]any{"access_ttl": 300}, "app_url": "https://shop.example.com/",
	}).json(t)
	appID := app["id"].(string)

	// SEC-9: exact URLs only, https outside localhost, no wildcards.
	for name, body := range map[string]map[string]any{
		"wildcard redirect":  {"name": "x", "type": "spa", "redirect_uris": []string{"https://*.example.com/cb"}},
		"http redirect":      {"name": "x", "type": "spa", "redirect_uris": []string{"http://shop.example.com/cb"}},
		"javascript scheme":  {"name": "x", "type": "spa", "redirect_uris": []string{"javascript:alert(1)"}},
		"fragment":           {"name": "x", "type": "spa", "redirect_uris": []string{"https://shop.example.com/cb#frag"}},
		"origin with path":   {"name": "x", "type": "spa", "allowed_origins": []string{"https://shop.example.com/app"}},
		"wildcard origin":    {"name": "x", "type": "spa", "allowed_origins": []string{"*"}},
		"custom scheme, spa": {"name": "x", "type": "spa", "redirect_uris": []string{"com.example.app:/cb"}},
		"bad type":           {"name": "x", "type": "desktop"},
		"ttl out of range":   {"name": "x", "type": "spa", "token_settings": map[string]any{"access_ttl": 86400}},
		"unknown ttl":        {"name": "x", "type": "spa", "token_settings": map[string]any{"forever": 1}},
	} {
		if res := admin.do("POST", "/v1/admin/apps", body); res.status != 422 {
			t.Errorf("%s: status %d, want 422 (%s)", name, res.status, res.body)
		}
	}
	// Native apps may use a custom scheme.
	admin.expect(201, "POST", "/v1/admin/apps", map[string]any{"name": "Mobile", "type": "native", "redirect_uris": []string{"com.example.app:/cb"}})

	upd := admin.expect(200, "PATCH", "/v1/admin/apps/"+appID, map[string]any{"name": "Shop 2", "app_url": "https://shop.example.com/start", "type": "m2m"}).json(t)
	if upd["name"] != "Shop 2" || upd["type"] != "spa" || upd["app_url"] != "https://shop.example.com/start" || len(upd["redirect_uris"].([]any)) != 2 {
		t.Fatalf("app update: %v", upd)
	}
	if res := admin.do("DELETE", "/v1/admin/apps/"+service.DashboardAppID.String(), nil); res.status != 409 {
		t.Fatalf("deleted the built-in dashboard app: %d", res.status)
	}

	// The per-app access-token lifetime is honoured, and deleting the app ends its sessions.
	user := e.client()
	uid, _ := appUUID(appID)
	email := user.register(uid)
	if got := user.signIn(uid, email, goodPass).json(t)["expires_in"].(float64); got != 300 {
		t.Fatalf("expires_in = %v, want the app's 300", got)
	}
	admin.expect(204, "DELETE", "/v1/admin/apps/"+appID, nil)
	if res := user.do("GET", "/v1/me", nil); res.status != 401 {
		t.Fatalf("session outlived its app: %d", res.status)
	}
	admin.expect(404, "GET", "/v1/admin/apps/"+appID, nil)

	// Providers: the client secret goes in and never comes out (SEC-12).
	// (Providers are global and the test database is shared: start clean.)
	if _, err := e.app.Pool().Exec(context.Background(), `DELETE FROM oauth_providers WHERE type = 'google'`); err != nil {
		t.Fatal(err)
	}
	const clientSecret = "GOCSPX-super-secret-value"
	prov := admin.expect(201, "POST", "/v1/admin/providers", map[string]any{"type": "google", "client_id": "cid.apps.googleusercontent.com", "client_secret": clientSecret, "enabled": true})
	provID := prov.json(t)["id"].(string)
	for _, res := range []response{prov, admin.expect(200, "GET", "/v1/admin/providers", nil), admin.expect(200, "GET", "/v1/admin/providers/"+provID, nil),
		admin.expect(200, "PATCH", "/v1/admin/providers/"+provID, map[string]any{"client_secret": clientSecret + "-2", "enabled": false})} {
		if strings.Contains(string(res.body), "GOCSPX") || strings.Contains(string(res.body), "secret") {
			t.Fatalf("provider response exposes the client secret: %s", res.body)
		}
	}
	var stored []byte
	if err := e.app.Pool().QueryRow(context.Background(), `SELECT client_secret_encrypted FROM oauth_providers WHERE id = $1`, provID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(stored), "GOCSPX") {
		t.Fatal("client secret stored in plaintext")
	}
	if res := admin.do("POST", "/v1/admin/providers", map[string]any{"type": "google", "client_id": "x", "client_secret": "y"}); res.status != 409 {
		t.Fatalf("duplicate provider: %d", res.status)
	}
	if res := admin.do("POST", "/v1/admin/providers", map[string]any{"type": "facebook", "client_id": "x", "client_secret": "y"}); res.status != 422 {
		t.Fatalf("unsupported provider: %d", res.status)
	}
	admin.expect(204, "DELETE", "/v1/admin/providers/"+provID, nil)

	rot := admin.expect(200, "POST", "/v1/admin/signing-keys/rotate", nil).json(t)
	jwks := e.client().expect(200, "GET", "/.well-known/jwks.json", nil)
	if kid := rot["active_kid"].(string); kid == "" || !strings.Contains(string(jwks.body), kid) {
		t.Fatalf("rotated key not published: %v", rot)
	}
}

func TestAuditLog(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	admin := e.adminClient()
	c := e.client()
	email := c.register(appID)
	e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": "wrong-password-xx"})
	c.signIn(appID, email, goodPass)
	userID := c.expect(200, "GET", "/v1/me", nil).json(t)["id"].(string)
	c.expect(204, "POST", "/v1/signout", nil)
	e.settle()

	events := admin.expect(200, "GET", "/v1/admin/audit-events?actor_id="+userID+"&limit=100", nil)
	actions := map[string]map[string]any{}
	for _, ev := range events.json(t)["data"].([]any) {
		m := ev.(map[string]any)
		actions[m["action"].(string)+"/"+m["result"].(string)] = m
	}
	for _, want := range []string{"user.created/success", "user.email_verified/success", "signin.password/failure", "session.created/success", "session.revoked/success"} {
		if actions[want] == nil {
			t.Errorf("audit log is missing %s (have %v)", want, keys(actions))
		}
	}
	// AUD-2: who, what, where, when, outcome.
	if ev := actions["session.created/success"]; ev != nil {
		if ev["actor_type"] != "user" || ev["ip"] != c.ip || ev["request_id"] == nil || ev["user_agent"] == nil || ev["occurred_at"] == nil || ev["target_type"] != "session" {
			t.Errorf("audit entry incomplete: %v", ev)
		}
	}
	for _, secret := range []string{goodPass, "wrong-password-xx", c.refresh, "rt_", "eyJ"} {
		if secret != "" && strings.Contains(string(events.body), secret) {
			t.Errorf("audit log contains %q", secret)
		}
	}
	if failed := admin.expect(200, "GET", "/v1/admin/audit-events?result=failure&actor_id="+userID, nil).json(t)["data"].([]any); len(failed) != 1 {
		t.Errorf("result filter: %d events", len(failed))
	}
	// Append-only: no write path exists in the API.
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if res := admin.do(method, "/v1/admin/audit-events", map[string]any{}); res.status != 405 {
			t.Errorf("%s /v1/admin/audit-events: %d, want 405", method, res.status)
		}
	}
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestRateLimitsAndLockout(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	owner := e.client()
	email := owner.register(appID)

	// SEC-4: after repeated failures the account locks; even the right
	// password then gets the same answer as a wrong one.
	for i := range 5 {
		res := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": fmt.Sprintf("wrong-guess-%d", i)})
		if res.status != 401 {
			t.Fatalf("guess %d: %d", i+1, res.status)
		}
	}
	// (The per-account rate limit of 5/min has also been reached; step past it.)
	e.advance(0)
	locked := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": goodPass})
	if locked.status != 401 && locked.status != 429 {
		t.Fatalf("locked account accepted the right password: %d", locked.status)
	}
	if locked.status == 429 {
		if ra := locked.header.Get("Retry-After"); ra == "" || ra == "0" {
			t.Errorf("429 without a usable Retry-After: %q", ra)
		}
		if locked.header.Get("Content-Type") != "application/problem+json" || locked.code(t) != "rate_limited" {
			t.Errorf("429 body: %s", locked.body)
		}
	}

	// SEC-3: per-IP limit on sign-in, whatever the account.
	flood := e.client()
	last := 0
	for i := range 25 {
		last = flood.do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": fmt.Sprintf("flood-%d@example.com", i), "password": "whatever-password"}).status
	}
	if last != 429 {
		t.Fatalf("25 sign-ins from one IP: last status %d, want 429", last)
	}
	// Other IPs are unaffected.
	if res := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": uniqueEmail("x"), "password": "whatever-password"}); res.status != 401 {
		t.Fatalf("unrelated IP was limited: %d", res.status)
	}
	// A spoofed X-Forwarded-For from an untrusted peer must not grant a fresh bucket:
	// covered by TestClientIP in the httpapi package.
}

var secretShapes = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.|rt_[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}|ogk_[0-9a-f]{12}_[A-Za-z0-9_-]{20,}`)

// PRD §9.4.3: no secrets or tokens are ever logged.
func TestNothingSecretIsLogged(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)
	secret, codes := c.enrollTOTP()
	c.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": c.refresh}, noAuth())
	e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": "a-wrong-password-attempt"})
	e.client().expect(202, "POST", "/v1/password/forgot", map[string]any{"app_id": appID, "email": email})
	resetToken := e.mailToken(email, "Reset your", 0)
	key := e.apiKey(service.AllScopes...)
	e.client().do("GET", "/v1/admin/users?q="+email, nil, withBearer(key))
	e.client().do("POST", "/v1/token/refresh", map[string]any{"refresh_token": "rt_AAAAAAAAAAAAAAAAAAAAAA.bogusbogusbogusbogusbogusbogus"})
	c.expect(204, "POST", "/v1/signout", nil)
	e.settle()

	logs := e.logs.String()
	if len(logs) < 500 {
		t.Fatalf("expected request logs, got %d bytes", len(logs))
	}
	for name, s := range map[string]string{
		"password": goodPass, "wrong password": "a-wrong-password-attempt", "access token": c.access, "refresh token": c.refresh,
		"TOTP secret": secret, "recovery code": codes[0], "reset token": resetToken, "API key": key, "master key": masterKey,
		"database password": "ogauth:ogauth@",
	} {
		if strings.Contains(logs, s) {
			t.Errorf("logs contain the %s", name)
		}
	}
	if m := secretShapes.FindString(logs); m != "" {
		t.Errorf("logs contain something token-shaped: %.40s…", m)
	}
}

func TestIdempotencyKeys(t *testing.T) {
	e := newEnv(t)
	admin := e.adminClient()
	email := uniqueEmail("idem")
	key := withHeader("Idempotency-Key", "create-"+email)

	first := admin.expect(201, "POST", "/v1/admin/users", map[string]any{"email": email}, key)
	// A retry (say, after a client timeout) gets the original answer, not a 409.
	retry := admin.expect(201, "POST", "/v1/admin/users", map[string]any{"email": email}, key)
	if string(first.body) != string(retry.body) || retry.header.Get("Idempotent-Replayed") != "true" {
		t.Fatalf("retry was not replayed:\n%s\n%s", first.body, retry.body)
	}
	if found := admin.expect(200, "GET", "/v1/admin/users?q="+email, nil).json(t)["data"].([]any); len(found) != 1 {
		t.Fatalf("retry created a duplicate: %d users", len(found))
	}
	// Without a key the same request is a genuine duplicate.
	admin.expect(409, "POST", "/v1/admin/users", map[string]any{"email": email})
	// The same key with a different body is a client bug, not a replay.
	if res := admin.do("POST", "/v1/admin/users", map[string]any{"email": uniqueEmail("other")}, key); res.status != 422 || res.code(t) != "idempotency_key_reused" {
		t.Fatalf("key reuse with another body: %d %s", res.status, res.body)
	}

	// Keys are private to the caller: another key holder is not served the stored response.
	other := e.adminClient()
	if res := other.do("POST", "/v1/admin/users", map[string]any{"email": email}, key); res.status != 409 || res.header.Get("Idempotent-Replayed") != "" {
		t.Fatalf("another caller got a replay: %d", res.status)
	}

	// A one-time secret in a replayed response is the same secret, and is not readable in Redis.
	k1 := admin.expect(201, "POST", "/v1/admin/api-keys", map[string]any{"name": "idem", "scopes": []string{"users:read"}}, withHeader("Idempotency-Key", "key-"+email)).json(t)
	k2 := admin.expect(201, "POST", "/v1/admin/api-keys", map[string]any{"name": "idem", "scopes": []string{"users:read"}}, withHeader("Idempotency-Key", "key-"+email)).json(t)
	if k1["key"] != k2["key"] {
		t.Fatal("replayed API key creation returned a different key")
	}
	rdb := redisClient(t, e)
	keys, _ := rdb.Keys(context.Background(), "idem:*").Result()
	for _, rk := range keys {
		if v, _ := rdb.Get(context.Background(), rk).Result(); strings.Contains(v, k1["key"].(string)) || strings.Contains(v, email) {
			t.Fatalf("idempotency record %s stores the response in plaintext", rk)
		}
	}
}
