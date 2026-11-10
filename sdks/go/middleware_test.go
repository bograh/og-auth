package ogauth

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func serve(h http.Handler, authorization string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/api/thing", nil)
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestMiddleware(t *testing.T) {
	f := newFakeAuth(t)
	v := f.verifier(t)
	var seen *Claims
	h := v.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = FromContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))

	for name, auth := range map[string]string{
		"no header": "", "wrong scheme": "Basic dXNlcjpwYXNz", "empty bearer": "Bearer ", "garbage": "Bearer not.a.token",
	} {
		seen = nil
		w := serve(h, auth)
		if w.Code != 401 || seen != nil || !strings.HasPrefix(w.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("%s: status %d, handler ran=%v, challenge=%q", name, w.Code, seen != nil, w.Header().Get("WWW-Authenticate"))
		}
		var body map[string]any
		if w.Header().Get("Content-Type") != "application/problem+json" || json.Unmarshal(w.Body.Bytes(), &body) != nil || body["code"] == nil {
			t.Errorf("%s: not a problem response: %s", name, w.Body)
		}
	}

	w := serve(h, "Bearer "+f.sign(f.spec()))
	if w.Code != 204 || seen == nil || seen.Subject != "user-1" {
		t.Fatalf("valid token: status %d claims %+v", w.Code, seen)
	}
	// The scheme is case-insensitive (RFC 9110).
	if w := serve(h, "bearer "+f.sign(f.spec())); w.Code != 204 {
		t.Fatalf("lower-case scheme: %d", w.Code)
	}
}

func TestMiddlewareAnswers503WhenRevocationStateIsLost(t *testing.T) {
	old := pollInterval
	pollInterval = 50 * time.Millisecond
	t.Cleanup(func() { pollInterval = old })
	f := newFakeAuth(t)
	v := f.verifier(t, strict, func(c *Config) { c.MaxStaleness = 200 * time.Millisecond })
	h := v.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	token := "Bearer " + f.sign(f.spec())
	f.setDown(true)
	f.dropStreams()
	var w *httptest.ResponseRecorder
	waitFor(t, 5*time.Second, "503", func() bool { w = serve(h, token); return w.Code == 503 })
	// Retryable, and distinct from "your token is bad".
	if w.Header().Get("Retry-After") == "" || w.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("503 headers: %v", w.Header())
	}
}

func TestRequireHelpers(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	run := func(mw func(http.Handler) http.Handler, claims *Claims) int {
		r := httptest.NewRequest("GET", "/", nil)
		if claims != nil {
			r = r.WithContext(NewContext(context.Background(), claims))
		}
		w := httptest.NewRecorder()
		mw(ok).ServeHTTP(w, r)
		return w.Code
	}
	admin := &Claims{Roles: []string{"admin"}, Permissions: []string{"billing:read"}, AMR: []string{"pwd", "otp", "mfa"}}
	plain := &Claims{AMR: []string{"pwd"}}

	cases := []struct {
		name   string
		mw     func(http.Handler) http.Handler
		claims *Claims
		want   int
	}{
		{"role held", RequireRole("admin"), admin, 204},
		{"role missing", RequireRole("admin"), plain, 403},
		{"role is exact, not a prefix", RequireRole("adm"), admin, 403},
		{"permission held", RequirePermission("billing:read"), admin, 204},
		{"permission missing", RequirePermission("billing:write"), admin, 403},
		{"mfa session", RequireMFA(), admin, 204},
		{"password-only session", RequireMFA(), plain, 403},
		{"recent auth", RequireRecentAuth(5 * time.Minute), &Claims{AuthTime: time.Now().Add(-time.Minute)}, 204},
		{"stale auth", RequireRecentAuth(5 * time.Minute), &Claims{AuthTime: time.Now().Add(-time.Hour)}, 403},
		{"org required", RequireOrg(), &Claims{OrgID: "o1"}, 204},
		{"no org", RequireOrg(), plain, 403},
		{"impersonated", RejectImpersonation(), &Claims{ActorID: "op"}, 403},
		{"not impersonated", RejectImpersonation(), plain, 204},
		// Wired up without Middleware in front: must not let the request through.
		{"no claims in context", RequireRole("admin"), nil, 401},
		{"no claims, mfa", RequireMFA(), nil, 401},
	}
	for _, tc := range cases {
		if got := run(tc.mw, tc.claims); got != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestAdminClient(t *testing.T) {
	var calls atomic.Int64
	var idemKeys []string
	var lastQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+testAPIKey {
			w.WriteHeader(401)
			return
		}
		lastQuery = r.URL.RawQuery
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/admin/users":
			idemKeys = append(idemKeys, r.Header.Get("Idempotency-Key"))
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), "invalid") {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(422)
				_, _ = w.Write([]byte(`{"status":422,"code":"validation_failed","detail":"Some fields are invalid.","request_id":"req-1","errors":[{"field":"email","message":"Enter a valid email address."}]}`))
				return
			}
			if n < 3 { // fail twice, then succeed
				w.WriteHeader(503)
				return
			}
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"id":"u-1","email":"kofi@example.com","status":"active","public_metadata":{"plan":"pro"}}`))
		case r.Method == "GET" && r.URL.Path == "/v1/admin/users":
			_, _ = w.Write([]byte(`{"data":[{"id":"u-1","email":"kofi@example.com"}],"next_cursor":"abc"}`))
		case r.Method == "GET" && r.URL.Path == "/v1/admin/users/missing":
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"status":404,"code":"not_found"}`))
		case r.Method == "DELETE" && r.URL.Path == "/v1/admin/sessions/s-1":
			if n%2 == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(429)
				return
			}
			w.WriteHeader(204)
		default:
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	c, err := NewAdminClient(srv.URL+"/", testAPIKey)
	if err != nil {
		t.Fatal(err)
	}
	c.backoff = time.Millisecond
	ctx := context.Background()

	// Transient failures are retried, with one idempotency key throughout.
	u, err := c.Users.Create(ctx, CreateUserParams{Email: "kofi@example.com", EmailVerified: true})
	if err != nil || u.ID != "u-1" || u.PublicMetadata["plan"] != "pro" {
		t.Fatalf("create: %+v %v", u, err)
	}
	if len(idemKeys) != 3 || idemKeys[0] == "" || idemKeys[0] != idemKeys[1] || idemKeys[1] != idemKeys[2] {
		t.Fatalf("idempotency keys across retries: %v", idemKeys)
	}
	// A different call gets a different key.
	idemKeys = nil
	_, err = c.Users.Create(ctx, CreateUserParams{Email: "invalid"})
	var apiErr *APIError
	if !asAPIError(err, &apiErr) || apiErr.Status != 422 || apiErr.Code != "validation_failed" || apiErr.RequestID != "req-1" ||
		len(apiErr.Fields) != 1 || apiErr.Fields[0].Field != "email" {
		t.Fatalf("validation error: %v", err)
	}
	// Client errors are not retried.
	if len(idemKeys) != 1 {
		t.Fatalf("a 422 was retried %d times", len(idemKeys)-1)
	}
	if !strings.Contains(err.Error(), "email: Enter a valid email address.") {
		t.Errorf("error message should say what to fix: %v", err)
	}

	page, err := c.Users.List(ctx, ListUsersParams{Query: "kofi@", Status: "active", Limit: 25, Cursor: "xyz"})
	if err != nil || len(page.Data) != 1 || page.NextCursor != "abc" {
		t.Fatalf("list: %+v %v", page, err)
	}
	for _, want := range []string{"q=kofi%40", "status=active", "limit=25", "cursor=xyz"} {
		if !strings.Contains(lastQuery, want) {
			t.Errorf("query %q lacks %s", lastQuery, want)
		}
	}
	if _, err := c.Users.Get(ctx, "missing"); !IsNotFound(err) {
		t.Fatalf("404: %v", err)
	}
	// 429 is retried after Retry-After.
	start := time.Now()
	calls.Store(0)
	if err := c.Sessions.Revoke(ctx, "s-1"); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if time.Since(start) < 900*time.Millisecond {
		t.Errorf("Retry-After ignored (took %v)", time.Since(start))
	}
}

func asAPIError(err error, target **APIError) bool {
	e, ok := err.(*APIError) //nolint:errorlint // test helper
	*target = e
	return ok
}

func TestAdminClientErrorsDoNotLeakTheKey(t *testing.T) {
	if _, err := NewAdminClient("not a url", testAPIKey); err == nil {
		t.Fatal("bad issuer accepted")
	}
	if _, err := NewAdminClient("https://auth.example.com", ""); err == nil {
		t.Fatal("empty API key accepted")
	}
	c, _ := NewAdminClient("http://127.0.0.1:1", testAPIKey, WithRetries(0))
	_, err := c.Users.Get(context.Background(), "u-1")
	if err == nil || strings.Contains(err.Error(), testAPIKey) || strings.Contains(err.Error(), "test-secret") {
		t.Fatalf("network error: %v", err)
	}
	// Cancellation is honoured between retries.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	c2, _ := NewAdminClient("http://127.0.0.1:1", testAPIKey, WithRetries(50))
	c2.backoff = 20 * time.Millisecond
	start := time.Now()
	if _, err := c2.Users.Get(ctx, "u-1"); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("cancellation not honoured: %v after %v", err, time.Since(start))
	}
}

func TestAdminClientProjects(t *testing.T) {
	var gotProject []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotProject = append(gotProject, r.Header.Get("Og-Auth-Project"))
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/admin/projects":
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"id":"p-1","slug":"acme","name":"Acme"}`))
		case r.Method == "GET" && r.URL.Path == "/v1/admin/projects":
			_, _ = w.Write([]byte(`{"data":[{"id":"default-id","slug":"default","name":"Default"},{"id":"p-1","slug":"acme","name":"Acme"}]}`))
		case r.Method == "GET" && r.URL.Path == "/v1/admin/users/u-1":
			_, _ = w.Write([]byte(`{"id":"u-1","email":"ama@example.com"}`))
		case r.Method == "DELETE" && r.URL.Path == "/v1/admin/projects/p-1":
			w.WriteHeader(204)
		default:
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	c, err := NewAdminClient(srv.URL, testAPIKey)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	p, err := c.Projects.Create(ctx, "acme", "Acme")
	if err != nil || p.ID != "p-1" {
		t.Fatalf("create: %+v %v", p, err)
	}
	list, err := c.Projects.List(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("list: %+v %v", list, err)
	}
	// ForProject scopes every service of the copy, and only the copy.
	acme := c.ForProject("acme")
	if _, err := acme.Users.Get(ctx, "u-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Users.Get(ctx, "u-1"); err != nil {
		t.Fatal(err)
	}
	if err := c.Projects.Delete(ctx, "p-1"); err != nil {
		t.Fatal(err)
	}
	want := []string{"", "", "acme", "", ""}
	if strings.Join(gotProject, ",") != strings.Join(want, ",") {
		t.Fatalf("Og-Auth-Project headers %q, want %q", gotProject, want)
	}
	scoped, _ := NewAdminClient(srv.URL, testAPIKey, WithProject("acme"))
	gotProject = nil
	_, _ = scoped.Users.Get(ctx, "u-1")
	if len(gotProject) != 1 || gotProject[0] != "acme" {
		t.Fatalf("WithProject header: %q", gotProject)
	}
}
