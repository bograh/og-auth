package e2e

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// hookServer plays the customer's hook endpoint.
type hookServer struct {
	srv *httptest.Server
	mu  sync.Mutex
	// answer builds the reply for a request body; delay holds it back.
	answer   func(req map[string]any) any
	delay    time.Duration
	secret   string
	badSigs  int
	requests []map[string]any
}

func newHookServer(t *testing.T) *hookServer {
	h := &hookServer{}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		h.mu.Lock()
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		h.requests = append(h.requests, req)
		if !validSignature(r.Header.Get("Og-Auth-Signature"), h.secret, body) {
			h.badSigs++
		}
		answer, delay := h.answer, h.delay
		h.mu.Unlock()
		time.Sleep(delay)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer(req))
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *hookServer) set(answer func(map[string]any) any, delay time.Duration) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.answer, h.delay = answer, delay
}

func validSignature(header, secret string, body []byte) bool {
	var ts, v1 string
	for _, part := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(part, "=")
		switch k {
		case "t":
			ts = v
		case "v1":
			v1 = v
		}
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "." + string(body)))
	return ts != "" && hmac.Equal([]byte(v1), []byte(hex.EncodeToString(mac.Sum(nil))))
}

func TestPreSignUpHook(t *testing.T) {
	e := newEnv(t)
	admin := e.adminClient()
	appID := e.newApp("native")
	hook := newHookServer(t)
	hook.set(func(req map[string]any) any {
		if strings.HasPrefix(req["email"].(string), "blocked") {
			return map[string]any{"allow": false, "reason": "Only invited testers can sign up."}
		}
		return map[string]any{"allow": true, "public_metadata": map[string]any{"plan": "trial"}}
	}, 0)
	res := admin.expect(200, "PUT", "/v1/admin/hooks/pre_sign_up", map[string]any{"url": hook.srv.URL}).json(t)
	hook.secret = res["secret"].(string)
	if !strings.HasPrefix(hook.secret, "whsec_") || res["hook"].(map[string]any)["fail_open"] != false {
		t.Fatalf("hook: %v", res)
	}

	// Refused, with the customer's reason.
	blocked := uniqueEmail("blocked")
	if r := e.client().do("POST", "/v1/signup", map[string]any{"app_id": appID, "email": blocked, "password": goodPass}); r.status != 403 ||
		r.code(t) != "sign_up_denied" || !strings.Contains(string(r.body), "invited testers") {
		t.Fatalf("blocked sign-up: %d %s", r.status, r.body)
	}
	// Allowed, starting with the hook's public metadata.
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)
	if me := c.expect(200, "GET", "/v1/me", nil).json(t); me["public_metadata"].(map[string]any)["plan"] != "trial" {
		t.Fatalf("public metadata: %v", me)
	}
	// Magic links to new addresses ask too.
	e.client().expect(202, "POST", "/v1/signin/magic-link", map[string]any{"app_id": appID, "email": "blocked-" + email})
	tok := e.mailToken("blocked-"+email, "sign-in link", 0)
	if r := e.client().do("POST", "/v1/signin/magic-link/verify", map[string]any{"app_id": appID, "token": tok}); r.status != 403 {
		t.Fatalf("magic-link sign-up past the hook: %d", r.status)
	}

	// Fail closed by default: a hook that times out refuses sign-ups...
	admin.expect(200, "PUT", "/v1/admin/hooks/pre_sign_up", map[string]any{"url": hook.srv.URL, "timeout_ms": 200})
	hook.set(func(map[string]any) any { return map[string]any{"allow": true} }, 600*time.Millisecond)
	if r := e.client().do("POST", "/v1/signup", map[string]any{"app_id": appID, "email": uniqueEmail("slow"), "password": goodPass}); r.status != 503 {
		t.Fatalf("timed-out hook, fail closed: %d", r.status)
	}
	// ...and fail open lets them through.
	admin.expect(200, "PUT", "/v1/admin/hooks/pre_sign_up", map[string]any{"url": hook.srv.URL, "fail_open": true})
	e.client().expect(202, "POST", "/v1/signup", map[string]any{"app_id": appID, "email": uniqueEmail("slow"), "password": goodPass})

	hook.mu.Lock()
	defer hook.mu.Unlock()
	if hook.badSigs != 0 {
		t.Fatalf("%d hook requests had a bad signature", hook.badSigs)
	}
	if first := hook.requests[0]; first["type"] != "pre_sign_up" || first["method"] != "password" || first["app_id"] != appID.String() {
		t.Fatalf("hook request: %v", first)
	}
}

func TestPreTokenHook(t *testing.T) {
	e := newEnv(t)
	admin := e.adminClient()
	appID := e.newApp("native")
	email := e.client().register(appID)
	hook := newHookServer(t)
	hook.set(func(req map[string]any) any {
		user := req["user"].(map[string]any)
		return map[string]any{"claims": map[string]any{"tenant": "t-42", "user_email": user["email"]}}
	}, 0)
	hook.secret = admin.expect(200, "PUT", "/v1/admin/hooks/pre_token", map[string]any{"url": hook.srv.URL}).json(t)["secret"].(string)

	c := e.client()
	c.signIn(appID, email, goodPass)
	if claims := c.claims(); claims["tenant"] != "t-42" || claims["user_email"] != email {
		t.Fatalf("custom claims: %v", claims)
	}
	c.expect(200, "GET", "/v1/me", nil) // the server accepts its own tokens with extras
	// Refresh asks again.
	c.adopt(c.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": c.refresh}, noAuth()))
	if c.claims()["tenant"] != "t-42" {
		t.Fatal("custom claims lost on refresh")
	}

	// A hook that tries to set a reserved claim has failed: fail closed refuses.
	hook.set(func(map[string]any) any { return map[string]any{"claims": map[string]any{"sub": "someone-else"}} }, 0)
	if r := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": goodPass}); r.status != 503 ||
		r.code(t) != "hook_unavailable" {
		t.Fatalf("reserved claim, fail closed: %d %s", r.status, r.body)
	}
	// Fail open issues the token without the extras.
	admin.expect(200, "PUT", "/v1/admin/hooks/pre_token", map[string]any{"url": hook.srv.URL, "fail_open": true})
	d := e.client()
	d.signIn(appID, email, goodPass)
	if claims := d.claims(); claims["sub"] == "someone-else" || claims["tenant"] != nil {
		t.Fatalf("fail-open claims: %v", claims)
	}
	// Removing the hook stops the calls.
	admin.expect(204, "DELETE", "/v1/admin/hooks/pre_token", nil)
	hook.mu.Lock()
	before := len(hook.requests)
	hook.mu.Unlock()
	e.client().signIn(appID, email, goodPass)
	hook.mu.Lock()
	defer hook.mu.Unlock()
	if len(hook.requests) != before {
		t.Fatal("a deleted hook was still called")
	}
	if hook.badSigs != 0 {
		t.Fatalf("%d hook requests had a bad signature", hook.badSigs)
	}
}
