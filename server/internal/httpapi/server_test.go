package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/logging"
)

type fakeKeys struct {
	set *jose.JSONWebKeySet
	err error
}

func (f fakeKeys) JWKSFor(context.Context, uuid.UUID) (*jose.JSONWebKeySet, error) {
	return f.set, f.err
}

func okPing(context.Context) error { return nil }

func testKeySet(t *testing.T) *jose.JSONWebKeySet {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: pub, KeyID: "kid-1", Algorithm: "EdDSA", Use: "sig"}}}
}

func newTestHandler(t *testing.T, mutate func(*Deps)) (http.Handler, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	deps := Deps{
		Logger:   logging.New(&logs, "debug", "json"),
		Postgres: PingerFunc(okPing),
		Redis:    PingerFunc(okPing),
		Keys:     fakeKeys{set: testKeySet(t)},
	}
	if mutate != nil {
		mutate(&deps)
	}
	return NewHandler(deps), &logs
}

func do(t *testing.T, h http.Handler, method, target string, hdr map[string]string) *http.Response {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Result()
}

func decode[T any](t *testing.T, res *http.Response) T {
	t.Helper()
	var v T
	if err := json.NewDecoder(res.Body).Decode(&v); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	return v
}

func TestHealthz(t *testing.T) {
	// Liveness must not depend on PostgreSQL or Redis.
	h, _ := newTestHandler(t, func(d *Deps) {
		d.Postgres = PingerFunc(func(context.Context) error { return errors.New("down") })
		d.Redis = PingerFunc(func(context.Context) error { return errors.New("down") })
	})
	res := do(t, h, http.MethodGet, "/healthz", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", res.StatusCode)
	}
	if body := decode[map[string]string](t, res); body["status"] != "ok" {
		t.Errorf("body = %v", body)
	}
}

func TestReadyz(t *testing.T) {
	down := PingerFunc(func(context.Context) error {
		return errors.New("dial postgres://og:hunter2@db:5432/og: connection refused")
	})
	cases := []struct {
		name          string
		pg, redis     Pinger
		wantStatus    int
		wantPG, wantR string
	}{
		{"all up", PingerFunc(okPing), PingerFunc(okPing), 200, "ok", "ok"},
		{"postgres down", down, PingerFunc(okPing), 503, "fail", "ok"},
		{"redis down", PingerFunc(okPing), down, 503, "ok", "fail"},
		{"both down", down, down, 503, "fail", "fail"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, logs := newTestHandler(t, func(d *Deps) { d.Postgres, d.Redis = tc.pg, tc.redis })
			res := do(t, h, http.MethodGet, "/readyz", nil)
			raw, _ := io.ReadAll(res.Body)
			if res.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d", res.StatusCode, tc.wantStatus)
			}
			var body struct {
				Status string
				Checks struct{ Postgres, Redis string }
			}
			if err := json.Unmarshal(raw, &body); err != nil {
				t.Fatal(err)
			}
			if body.Checks.Postgres != tc.wantPG || body.Checks.Redis != tc.wantR {
				t.Errorf("checks = %+v", body.Checks)
			}
			// Failure detail is neither returned to the caller nor logged with credentials.
			if strings.Contains(string(raw), "refused") || strings.Contains(string(raw), "hunter2") {
				t.Errorf("response leaks failure detail: %s", raw)
			}
			if strings.Contains(logs.String(), "hunter2") {
				t.Errorf("logs leak credentials: %s", logs)
			}
		})
	}
}

func TestReadyzHonoursTimeout(t *testing.T) {
	h, _ := newTestHandler(t, func(d *Deps) {
		d.Redis = PingerFunc(func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() })
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the handler's derived context is already done
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestJWKS(t *testing.T) {
	h, _ := newTestHandler(t, nil)
	for _, path := range []string{"/.well-known/jwks.json", "/v1/.well-known/jwks.json"} {
		t.Run(path, func(t *testing.T) {
			res := do(t, h, http.MethodGet, path, nil)
			if res.StatusCode != http.StatusOK {
				t.Fatalf("status = %d", res.StatusCode)
			}
			if cc := res.Header.Get("Cache-Control"); !strings.Contains(cc, "max-age=300") {
				t.Errorf("Cache-Control = %q", cc)
			}
			if ct := res.Header.Get("Content-Type"); ct != "application/json" {
				t.Errorf("Content-Type = %q", ct)
			}
			body := decode[struct {
				Keys []map[string]any `json:"keys"`
			}](t, res)
			if len(body.Keys) != 1 || body.Keys[0]["kid"] != "kid-1" || body.Keys[0]["kty"] != "OKP" {
				t.Fatalf("keys = %v", body.Keys)
			}
			if _, private := body.Keys[0]["d"]; private {
				t.Fatal("JWKS exposes private key parameter")
			}
		})
	}
}

func TestJWKSUnavailable(t *testing.T) {
	h, _ := newTestHandler(t, func(d *Deps) { d.Keys = fakeKeys{err: errors.New("db: connection reset")} })
	res := do(t, h, http.MethodGet, "/.well-known/jwks.json", nil)
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d", res.StatusCode)
	}
	if ct := res.Header.Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("Content-Type = %q", ct)
	}
	if strings.Contains(string(raw), "connection reset") {
		t.Errorf("internal error leaked: %s", raw)
	}
	if cc := res.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("error responses must not be cached, Cache-Control = %q", cc)
	}
}

func TestSecurityHeaders(t *testing.T) {
	for _, hsts := range []bool{false, true} {
		h, _ := newTestHandler(t, func(d *Deps) { d.HSTS = hsts })
		res := do(t, h, http.MethodGet, "/healthz", nil)
		want := map[string]string{
			"X-Content-Type-Options":  "nosniff",
			"Referrer-Policy":         "no-referrer",
			"X-Frame-Options":         "DENY",
			"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
			"Cache-Control":           "no-store",
		}
		for k, v := range want {
			if got := res.Header.Get(k); got != v {
				t.Errorf("%s = %q, want %q", k, got, v)
			}
		}
		if got := res.Header.Get("Strict-Transport-Security"); (got != "") != hsts {
			t.Errorf("hsts=%v but Strict-Transport-Security = %q", hsts, got)
		}
	}
}

func TestRequestID(t *testing.T) {
	h, _ := newTestHandler(t, nil)

	res := do(t, h, http.MethodGet, "/healthz", nil)
	if id := res.Header.Get("X-Request-Id"); len(id) != 36 {
		t.Errorf("generated request id = %q", id)
	}

	res = do(t, h, http.MethodGet, "/healthz", map[string]string{"X-Request-Id": "client-trace-0001"})
	if id := res.Header.Get("X-Request-Id"); id != "client-trace-0001" {
		t.Errorf("well-formed inbound id not propagated: %q", id)
	}

	// Malformed inbound IDs are replaced, so callers cannot inject log content.
	res = do(t, h, http.MethodGet, "/healthz", map[string]string{"X-Request-Id": "bad id\" injected=1"})
	if id := res.Header.Get("X-Request-Id"); strings.Contains(id, "injected") || len(id) != 36 {
		t.Errorf("malformed inbound id accepted: %q", id)
	}
}

func TestProblemResponses(t *testing.T) {
	h, _ := newTestHandler(t, nil)
	cases := []struct {
		method, path string
		status       int
		code         string
	}{
		{http.MethodGet, "/nope", 404, "not_found"},
		{http.MethodDelete, "/healthz", 405, "method_not_allowed"},
		{http.MethodDelete, "/v1/me/sessions/not-a-uuid", 400, "invalid_request"},
	}
	for _, tc := range cases {
		res := do(t, h, tc.method, tc.path, map[string]string{"X-Request-Id": "trace-12345678"})
		if res.StatusCode != tc.status {
			t.Errorf("%s %s: status = %d, want %d", tc.method, tc.path, res.StatusCode, tc.status)
			continue
		}
		if ct := res.Header.Get("Content-Type"); ct != "application/problem+json" {
			t.Errorf("%s %s: Content-Type = %q", tc.method, tc.path, ct)
		}
		p := decode[map[string]any](t, res)
		if p["code"] != tc.code || p["status"] != float64(tc.status) || p["request_id"] != "trace-12345678" || p["title"] == "" {
			t.Errorf("%s %s: problem = %v", tc.method, tc.path, p)
		}
		if detail, _ := p["detail"].(string); strings.Contains(detail, "not-a-uuid") {
			t.Errorf("problem detail echoes caller input: %q", detail)
		}
	}
}

// The access log must record the route pattern, never the raw URL, because
// query strings and path segments can carry tokens.
func TestAccessLogOmitsURLSecrets(t *testing.T) {
	h, logs := newTestHandler(t, nil)
	do(t, h, http.MethodGet, "/v1/oauth/google/callback?code=SUPERSECRETCODE&state=STATEVALUE123", nil)
	do(t, h, http.MethodGet, "/unknown/path/SECRETINPATH?token=QUERYSECRET", nil)
	do(t, h, http.MethodGet, "/healthz", map[string]string{"Authorization": "Bearer HEADERSECRET123", "Cookie": "__Host-og_rt=COOKIESECRET"})

	out := logs.String()
	for _, secret := range []string{"SUPERSECRETCODE", "STATEVALUE123", "SECRETINPATH", "QUERYSECRET", "HEADERSECRET123", "COOKIESECRET"} {
		if strings.Contains(out, secret) {
			t.Errorf("access log leaks %q:\n%s", secret, out)
		}
	}
	for _, want := range []string{`"route":"/v1/oauth/{provider}/callback"`, `"route":"unmatched"`, `"route":"/healthz"`, `"status":404`} {
		if !strings.Contains(out, want) {
			t.Errorf("access log missing %s:\n%s", want, out)
		}
	}
}

func TestPanicRecovery(t *testing.T) {
	h, logs := newTestHandler(t, func(d *Deps) { d.Keys = panicKeys{} })
	res := do(t, h, http.MethodGet, "/.well-known/jwks.json", nil)
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d", res.StatusCode)
	}
	if strings.Contains(string(raw), "boom") {
		t.Errorf("panic value leaked to client: %s", raw)
	}
	if !strings.Contains(logs.String(), "panic in handler") || !strings.Contains(logs.String(), `"status":500`) {
		t.Errorf("panic not logged with 500 status: %s", logs)
	}
}

type panicKeys struct{}

func (panicKeys) JWKSFor(context.Context, uuid.UUID) (*jose.JSONWebKeySet, error) { panic("boom") }

func TestBodyLimit(t *testing.T) {
	h := limitBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	for size, want := range map[int]int{maxBodyBytes: 200, maxBodyBytes + 1: 413} {
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(make([]byte, size)))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("body of %d bytes: status = %d, want %d", size, rec.Code, want)
		}
	}
}

func TestLandingPageOnlyWhenConfigured(t *testing.T) {
	off, _ := newTestHandler(t, nil)
	if res := do(t, off, "GET", "/", nil); res.StatusCode != http.StatusNotFound {
		t.Fatalf("landing page off: GET / = %d", res.StatusCode)
	}
	on, _ := newTestHandler(t, func(d *Deps) {
		d.Landing = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("landing")) })
	})
	res := do(t, on, "GET", "/", nil)
	if body, _ := io.ReadAll(res.Body); res.StatusCode != 200 || string(body) != "landing" {
		t.Fatalf("landing page on: GET / = %d %q", res.StatusCode, body)
	}
	// Only the root itself: everything else still routes as before.
	if res := do(t, on, "GET", "/no-such-page", nil); res.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /no-such-page = %d", res.StatusCode)
	}
}
