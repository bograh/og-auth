package ogauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testAudience = "0192f0c4-0000-7000-8000-00000000a001"
	testAPIKey   = "ogk_0123456789ab_test-secret-test-secret-test-secret"
)

var b64 = base64.RawURLEncoding

// fakeAuth is a minimal Og-Auth: a JWKS, a revocation snapshot and an SSE
// stream the test can push events into.
type fakeAuth struct {
	t   testing.TB
	srv *httptest.Server

	edPriv ed25519.PrivateKey
	ecPriv *ecdsa.PrivateKey

	mu        sync.Mutex
	extraKeys []map[string]string
	sessions  []map[string]any
	users     []map[string]any
	streams   []chan string
	down      bool // every revocation endpoint answers 503

	jwksHits, snapshotHits, streamHits atomic.Int64
}

func newFakeAuth(t testing.TB) *fakeAuth {
	t.Helper()
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := &fakeAuth{t: t, edPriv: edPriv, ecPriv: ecPriv}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		f.jwksHits.Add(1)
		f.mu.Lock()
		defer f.mu.Unlock()
		keys := []map[string]string{
			{"kty": "OKP", "crv": "Ed25519", "kid": "ed-1", "alg": "EdDSA", "use": "sig", "x": b64.EncodeToString(edPriv.Public().(ed25519.PublicKey))},
			{"kty": "EC", "crv": "P-256", "kid": "ec-1", "alg": "ES256", "use": "sig",
				"x": b64.EncodeToString(ecPriv.X.FillBytes(make([]byte, 32))), "y": b64.EncodeToString(ecPriv.Y.FillBytes(make([]byte, 32)))},
			{"kty": "RSA", "kid": "future-key-type", "n": "AQAB", "e": "AQAB"}, // must be skipped, not fatal
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": append(keys, f.extraKeys...)})
	})
	authed := func(w http.ResponseWriter, r *http.Request) bool {
		f.mu.Lock()
		down := f.down
		f.mu.Unlock()
		if down {
			w.WriteHeader(http.StatusServiceUnavailable)
			return false
		}
		if r.Header.Get("Authorization") != "Bearer "+testAPIKey {
			w.WriteHeader(http.StatusUnauthorized)
			return false
		}
		return true
	}
	mux.HandleFunc("/v1/revocations", func(w http.ResponseWriter, r *http.Request) {
		f.snapshotHits.Add(1)
		if !authed(w, r) {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"as_of": time.Now().UTC(), "access_token_ttl": 3600,
			"sessions": append([]map[string]any{}, f.sessions...), "users": append([]map[string]any{}, f.users...),
		})
	})
	mux.HandleFunc("/v1/revocations/stream", func(w http.ResponseWriter, r *http.Request) {
		f.streamHits.Add(1)
		if !authed(w, r) {
			return
		}
		ch := make(chan string, 16)
		f.mu.Lock()
		f.streams = append(f.streams, ch)
		f.mu.Unlock()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "retry: 2000\n\n")
		w.(http.Flusher).Flush()
		for {
			select {
			case <-r.Context().Done():
				return
			case msg, ok := <-ch:
				if !ok {
					return
				}
				fmt.Fprint(w, msg)
				w.(http.Flusher).Flush()
			}
		}
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(func() {
		f.dropStreams()
		f.srv.CloseClientConnections()
		f.srv.Close()
	})
	return f
}

// revokeSession records a revocation in the snapshot and pushes it to
// connected streams.
func (f *fakeAuth) revokeSession(sid string, push bool) {
	now := time.Now().UTC()
	f.mu.Lock()
	f.sessions = append(f.sessions, map[string]any{"sid": sid, "revoked_at": now})
	streams := append([]chan string{}, f.streams...)
	f.mu.Unlock()
	if push {
		for _, ch := range streams {
			ch <- fmt.Sprintf("id: %d\nevent: session_revoked\ndata: {\"sid\":%q,\"revoked_at\":%q}\n\n", now.UnixMilli(), sid, now.Format(time.RFC3339Nano))
		}
	}
}

func (f *fakeAuth) revokeUser(userID string, validAfter time.Time) {
	f.mu.Lock()
	f.users = append(f.users, map[string]any{"user_id": userID, "tokens_valid_after": validAfter})
	streams := append([]chan string{}, f.streams...)
	f.mu.Unlock()
	for _, ch := range streams {
		ch <- fmt.Sprintf("id: 1\nevent: user_revoked\ndata: {\"user_id\":%q,\"tokens_valid_after\":%q}\n\n", userID, validAfter.Format(time.RFC3339Nano))
	}
}

// push sends a raw SSE message to every connected stream.
func (f *fakeAuth) push(msg string) {
	f.mu.Lock()
	streams := append([]chan string{}, f.streams...)
	f.mu.Unlock()
	for _, ch := range streams {
		ch <- msg
	}
}

// dropStreams ends every open stream, as a deploy or network blip would.
func (f *fakeAuth) dropStreams() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ch := range f.streams {
		close(ch)
	}
	f.streams = nil
}

func (f *fakeAuth) setDown(down bool) {
	f.mu.Lock()
	f.down = down
	f.mu.Unlock()
}

type tokenSpec struct {
	alg, kid, typ string
	iss, sub, sid string
	aud           any
	iat, exp      time.Time
	amr           []string
	extra         map[string]any
}

func (f *fakeAuth) spec() tokenSpec {
	now := time.Now()
	return tokenSpec{
		alg: "EdDSA", kid: "ed-1", typ: "at+jwt", iss: f.srv.URL, sub: "user-1", sid: "sess-1",
		aud: []string{testAudience}, iat: now, exp: now.Add(10 * time.Minute), amr: []string{"pwd"},
	}
}

func (f *fakeAuth) sign(s tokenSpec) string {
	header, _ := json.Marshal(map[string]string{"alg": s.alg, "kid": s.kid, "typ": s.typ})
	claims := map[string]any{
		"iss": s.iss, "sub": s.sub, "aud": s.aud, "sid": s.sid, "jti": "jti-1",
		"iat": s.iat.Unix(), "exp": s.exp.Unix(), "auth_time": s.iat.Add(-time.Minute).Unix(), "amr": s.amr,
	}
	for k, v := range s.extra {
		claims[k] = v
	}
	payload, _ := json.Marshal(claims)
	signed := b64.EncodeToString(header) + "." + b64.EncodeToString(payload)
	var sig []byte
	switch s.alg {
	case "EdDSA":
		sig = ed25519.Sign(f.edPriv, []byte(signed))
	case "ES256":
		digest := sha256.Sum256([]byte(signed))
		r, ss, _ := ecdsa.Sign(rand.Reader, f.ecPriv, digest[:])
		sig = append(r.FillBytes(make([]byte, 32)), ss.FillBytes(make([]byte, 32))...)
	}
	return signed + "." + b64.EncodeToString(sig)
}

func (f *fakeAuth) verifier(t *testing.T, mutate ...func(*Config)) *Verifier {
	t.Helper()
	cfg := Config{Issuer: f.srv.URL, Audience: testAudience}
	for _, m := range mutate {
		m(&cfg)
	}
	v, err := NewVerifier(context.Background(), cfg)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	t.Cleanup(v.Close)
	return v
}

func strict(c *Config) { c.Strict, c.APIKey = true, testAPIKey }

func TestVerifyValidTokens(t *testing.T) {
	f := newFakeAuth(t)
	v := f.verifier(t)
	ctx := context.Background()

	spec := f.spec()
	spec.amr = []string{"pwd", "otp", "mfa"}
	spec.extra = map[string]any{"roles": []string{"admin"}, "perms": []string{"billing:read"}, "org_id": "org-9"}
	c, err := v.Verify(ctx, f.sign(spec))
	if err != nil {
		t.Fatalf("EdDSA token: %v", err)
	}
	if c.Subject != "user-1" || c.SessionID != "sess-1" || c.Audience != testAudience || c.ID != "jti-1" ||
		!c.HasMFA() || !c.HasRole("admin") || c.HasRole("owner") || !c.HasPermission("billing:read") || c.OrgID != "org-9" ||
		c.ExpiresAt.Unix() != spec.exp.Unix() || c.IssuedAt.Unix() != spec.iat.Unix() {
		t.Fatalf("claims: %+v", c)
	}

	es := f.spec()
	es.alg, es.kid = "ES256", "ec-1"
	if _, err := v.Verify(ctx, f.sign(es)); err != nil {
		t.Fatalf("ES256 token: %v", err)
	}
	// "aud" as a plain string is equally valid JWT.
	str := f.spec()
	str.aud = testAudience
	if _, err := v.Verify(ctx, f.sign(str)); err != nil {
		t.Fatalf("string audience: %v", err)
	}
}

func TestVerifyRejects(t *testing.T) {
	f := newFakeAuth(t)
	v := f.verifier(t)
	ctx := context.Background()
	good := f.sign(f.spec())
	parts := strings.Split(good, ".")

	with := func(m func(*tokenSpec)) string {
		s := f.spec()
		m(&s)
		return f.sign(s)
	}
	// "alg":"none" with an empty signature.
	noneHeader := b64.EncodeToString([]byte(`{"alg":"none","kid":"ed-1","typ":"at+jwt"}`))
	// HS256 keyed with the public key bytes (algorithm confusion).
	hsHeader := b64.EncodeToString([]byte(`{"alg":"HS256","kid":"ed-1","typ":"at+jwt"}`))
	mac := hmac.New(sha256.New, f.edPriv.Public().(ed25519.PublicKey))
	mac.Write([]byte(hsHeader + "." + parts[1]))
	// An ES256 token that claims to be EdDSA under the Ed25519 kid.
	crossed := with(func(s *tokenSpec) { s.alg = "ES256" })

	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	forger := &fakeAuth{edPriv: otherKey, srv: f.srv}

	cases := map[string]string{
		"empty":                 "",
		"not a jwt":             "hello",
		"two parts":             parts[0] + "." + parts[1],
		"four parts":            good + ".extra",
		"tampered payload":      parts[0] + "." + b64.EncodeToString([]byte(`{"sub":"admin"}`)) + "." + parts[2],
		"tampered signature":    parts[0] + "." + parts[1] + "." + flipByte(parts[2]),
		"signed by another key": forger.sign(f.spec()),
		"alg none":              noneHeader + "." + parts[1] + ".",
		"hmac with public key":  hsHeader + "." + parts[1] + "." + b64.EncodeToString(mac.Sum(nil)),
		"alg/key mismatch":      crossed,
		"wrong issuer":          with(func(s *tokenSpec) { s.iss = "https://evil.example" }),
		"wrong audience":        with(func(s *tokenSpec) { s.aud = []string{"another-app"} }),
		"two audiences":         with(func(s *tokenSpec) { s.aud = []string{testAudience, "another-app"} }),
		"no audience":           with(func(s *tokenSpec) { s.aud = []string{} }),
		"expired":               with(func(s *tokenSpec) { s.iat, s.exp = time.Now().Add(-time.Hour), time.Now().Add(-time.Minute) }),
		"issued in the future":  with(func(s *tokenSpec) { s.iat = time.Now().Add(time.Hour); s.exp = time.Now().Add(2 * time.Hour) }),
		"not an access token":   with(func(s *tokenSpec) { s.typ = "JWT" }),
		"unknown kid":           with(func(s *tokenSpec) { s.kid = "nope" }),
		"missing sid":           with(func(s *tokenSpec) { s.sid = "" }),
		"missing sub":           with(func(s *tokenSpec) { s.sub = "" }),
		"oversized":             good + strings.Repeat("A", 9000),
	}
	for name, token := range cases {
		if c, err := v.Verify(ctx, token); !errors.Is(err, ErrInvalidToken) || c != nil {
			t.Errorf("%s: err=%v claims=%v, want ErrInvalidToken", name, err, c)
		}
	}
	if _, err := v.Verify(ctx, good); err != nil {
		t.Fatalf("control token rejected: %v", err)
	}
}

func TestExpiryIsCheckedEvenForCachedTokens(t *testing.T) {
	f := newFakeAuth(t)
	v := f.verifier(t)
	token := f.sign(f.spec())
	if _, err := v.Verify(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	// Still inside the clock-skew leeway just after expiry...
	v.now = func() time.Time { return time.Now().Add(10*time.Minute + 2*time.Second) }
	if _, err := v.Verify(context.Background(), token); err != nil {
		t.Fatalf("within leeway: %v", err)
	}
	// ...and rejected once past it, although the signature result is cached.
	v.now = func() time.Time { return time.Now().Add(10*time.Minute + 10*time.Second) }
	if _, err := v.Verify(context.Background(), token); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expired cached token accepted: %v", err)
	}
}

func TestClaimsAreCopies(t *testing.T) {
	f := newFakeAuth(t)
	v := f.verifier(t)
	spec := f.spec()
	spec.extra = map[string]any{"roles": []string{"viewer"}}
	token := f.sign(spec)
	first, _ := v.Verify(context.Background(), token)
	first.Roles[0], first.Subject = "admin", "someone-else"
	second, _ := v.Verify(context.Background(), token)
	if second.Roles[0] != "viewer" || second.Subject != "user-1" {
		t.Fatalf("a caller's mutation leaked into later verifications: %+v", second)
	}
}

func TestHotPathMakesNoNetworkCalls(t *testing.T) {
	f := newFakeAuth(t)
	v := f.verifier(t)
	before := f.jwksHits.Load()
	for i := range 500 {
		s := f.spec()
		s.sid = fmt.Sprintf("sess-%d", i) // distinct tokens: no cache hits
		if _, err := v.Verify(context.Background(), f.sign(s)); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.jwksHits.Load() - before; got != 0 {
		t.Fatalf("%d JWKS requests during verification, want 0", got)
	}
	// Og-Auth being down does not stop verification in standard mode.
	f.srv.CloseClientConnections()
	f.srv.Close()
	if _, err := v.Verify(context.Background(), f.sign(f.spec())); err != nil {
		t.Fatalf("verification failed while Og-Auth is down: %v", err)
	}
}

func TestUnknownKidsCannotFloodTheJWKSEndpoint(t *testing.T) {
	f := newFakeAuth(t)
	v := f.verifier(t)
	before := f.jwksHits.Load()
	for i := range 200 {
		s := f.spec()
		s.kid = fmt.Sprintf("random-%d", i)
		_, _ = v.Verify(context.Background(), f.sign(s))
	}
	if got := f.jwksHits.Load() - before; got > 1 {
		t.Fatalf("%d JWKS refetches for 200 bogus kids", got)
	}
}

func TestKeyRotationIsPickedUp(t *testing.T) {
	f := newFakeAuth(t)
	v := f.verifier(t)

	// A key that was not published when the verifier started.
	_, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	f.mu.Lock()
	f.extraKeys = append(f.extraKeys, map[string]string{"kty": "OKP", "crv": "Ed25519", "kid": "ed-2", "alg": "EdDSA", "use": "sig",
		"x": b64.EncodeToString(newPriv.Public().(ed25519.PublicKey))})
	f.mu.Unlock()
	rotated := &fakeAuth{edPriv: newPriv, srv: f.srv}
	s := f.spec()
	s.kid = "ed-2"
	token := rotated.sign(s)

	// Pretend the refetch cooldown has passed.
	v.keys.mu.Lock()
	v.keys.lastTry = time.Now().Add(-time.Minute)
	v.keys.mu.Unlock()
	if _, err := v.Verify(context.Background(), token); err != nil {
		t.Fatalf("token signed by a newly published key rejected: %v", err)
	}
	// Tokens from the previous key still verify (overlap).
	if _, err := v.Verify(context.Background(), f.sign(f.spec())); err != nil {
		t.Fatalf("old key dropped: %v", err)
	}
}

func TestConfigValidation(t *testing.T) {
	f := newFakeAuth(t)
	ctx := context.Background()
	for name, cfg := range map[string]Config{
		"no issuer":            {Audience: testAudience},
		"bad issuer":           {Issuer: "auth.example.com", Audience: testAudience},
		"no audience":          {Issuer: f.srv.URL},
		"strict without a key": {Issuer: f.srv.URL, Audience: testAudience, Strict: true},
	} {
		if _, err := NewVerifier(ctx, cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// AnyAudience is an explicit opt-out.
	v := f.verifier(t, func(c *Config) { c.Audience, c.AnyAudience = "", true })
	s := f.spec()
	s.aud = []string{"some-other-app"}
	if _, err := v.Verify(ctx, f.sign(s)); err != nil {
		t.Fatalf("AnyAudience: %v", err)
	}
	// Unreachable issuer: a clear startup error, not a verifier that rejects everything.
	if _, err := NewVerifier(ctx, Config{Issuer: "http://127.0.0.1:1", Audience: testAudience}); err == nil {
		t.Error("unreachable issuer accepted")
	}
}

func waitFor(t *testing.T, within time.Duration, what string, cond func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for time.Since(start) < within {
		if cond() {
			return time.Since(start)
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", within, what)
	return 0
}

func TestStrictModeRevocation(t *testing.T) {
	f := newFakeAuth(t)
	// Revoked before the verifier starts: must come from the snapshot.
	f.revokeSession("sess-old", false)
	v := f.verifier(t, strict)
	ctx := context.Background()

	tokenFor := func(sid, sub string, iat time.Time) string {
		s := f.spec()
		s.sid, s.sub, s.iat = sid, sub, iat
		return f.sign(s)
	}
	if _, err := v.Verify(ctx, tokenFor("sess-old", "user-1", time.Now())); !errors.Is(err, ErrRevoked) {
		t.Fatalf("session revoked before startup: %v", err)
	}
	live := tokenFor("sess-live", "user-1", time.Now())
	if _, err := v.Verify(ctx, live); err != nil {
		t.Fatalf("live session: %v", err)
	}
	waitFor(t, 2*time.Second, "stream connection", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return len(f.streams) == 1 })

	// A revocation pushed on the stream takes effect almost immediately,
	// including for a token whose signature check is already cached.
	f.revokeSession("sess-live", true)
	took := waitFor(t, 5*time.Second, "revocation to propagate", func() bool {
		_, err := v.Verify(ctx, live)
		return errors.Is(err, ErrRevoked)
	})
	if took > time.Second {
		t.Errorf("propagation took %v, want well under a second", took)
	}

	// User-level revocation: tokens issued before the cut-off die, a token
	// issued after it (the user signed in again) lives.
	cutoff := time.Now().Truncate(time.Second).Add(time.Second)
	before := tokenFor("sess-a", "user-2", cutoff.Add(-30*time.Second))
	after := tokenFor("sess-b", "user-2", cutoff)
	f.revokeUser("user-2", cutoff)
	waitFor(t, 5*time.Second, "user revocation", func() bool {
		_, err := v.Verify(ctx, before)
		return errors.Is(err, ErrRevoked)
	})
	if _, err := v.Verify(ctx, after); err != nil {
		t.Fatalf("token issued after the user's cut-off rejected: %v", err)
	}
	if _, err := v.Verify(ctx, tokenFor("sess-c", "user-3", time.Now().Add(-time.Minute))); err != nil {
		t.Fatalf("unrelated user affected: %v", err)
	}
}

func TestStrictModeFallsBackToPollingWhenTheStreamDrops(t *testing.T) {
	old := pollInterval
	pollInterval = 100 * time.Millisecond
	t.Cleanup(func() { pollInterval = old })

	f := newFakeAuth(t)
	v := f.verifier(t, strict)
	waitFor(t, 2*time.Second, "stream connection", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return len(f.streams) == 1 })
	s := f.spec()
	s.sid = "sess-gap"
	token := f.sign(s)

	// The stream dies, and the revocation happens while it is down: only the
	// snapshot knows about it.
	f.dropStreams()
	f.revokeSession("sess-gap", false)
	waitFor(t, 5*time.Second, "polling to pick up the revocation", func() bool {
		_, err := v.Verify(context.Background(), token)
		return errors.Is(err, ErrRevoked)
	})
	// And the stream is re-established.
	waitFor(t, 5*time.Second, "stream reconnect", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return len(f.streams) >= 1 })
}

func TestStrictModeFailsClosedWhenOgAuthIsUnreachable(t *testing.T) {
	old := pollInterval
	pollInterval = 50 * time.Millisecond
	t.Cleanup(func() { pollInterval = old })

	f := newFakeAuth(t)
	closed := f.verifier(t, strict, func(c *Config) { c.MaxStaleness = 300 * time.Millisecond })
	open := f.verifier(t, strict, func(c *Config) { c.MaxStaleness = 300 * time.Millisecond; c.FailOpen = true })
	token := f.sign(f.spec())
	for _, v := range []*Verifier{closed, open} {
		if _, err := v.Verify(context.Background(), token); err != nil {
			t.Fatalf("healthy: %v", err)
		}
	}

	f.setDown(true)
	f.dropStreams()
	// Past MaxStaleness the default is to stop trusting tokens: we can no
	// longer tell whether they were revoked.
	waitFor(t, 5*time.Second, "fail-closed", func() bool {
		_, err := closed.Verify(context.Background(), token)
		return errors.Is(err, ErrRevocationUnavailable)
	})
	if _, err := open.Verify(context.Background(), token); err != nil {
		t.Fatalf("FailOpen verifier rejected a token during the outage: %v", err)
	}
	// It recovers by itself.
	f.setDown(false)
	waitFor(t, 5*time.Second, "recovery", func() bool {
		_, err := closed.Verify(context.Background(), token)
		return err == nil
	})
}

func TestStrictModeStartup(t *testing.T) {
	f := newFakeAuth(t)
	f.setDown(true)
	// Fail closed: refuse to start blind.
	if _, err := NewVerifier(context.Background(), Config{Issuer: f.srv.URL, Audience: testAudience, Strict: true, APIKey: testAPIKey}); err == nil {
		t.Fatal("strict verifier started without a revocation snapshot")
	}
	// A wrong API key is reported with a hint, and the key is not echoed.
	f.setDown(false)
	_, err := NewVerifier(context.Background(), Config{Issuer: f.srv.URL, Audience: testAudience, Strict: true, APIKey: "ogk_wrong_key_value"})
	if err == nil || !strings.Contains(err.Error(), "revocations:read") || strings.Contains(err.Error(), "ogk_wrong") {
		t.Fatalf("wrong API key error: %v", err)
	}
}

func BenchmarkVerifyCached(b *testing.B) {
	f := newFakeAuth(b)
	v, err := NewVerifier(context.Background(), Config{Issuer: f.srv.URL, Audience: testAudience})
	if err != nil {
		b.Fatal(err)
	}
	defer v.Close()
	token := f.sign(f.spec())
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := v.Verify(ctx, token); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyUncached(b *testing.B) {
	f := newFakeAuth(b)
	v, err := NewVerifier(context.Background(), Config{Issuer: f.srv.URL, Audience: testAudience})
	if err != nil {
		b.Fatal(err)
	}
	defer v.Close()
	token := f.sign(f.spec())
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		v.mu.Lock()
		clear(v.verified)
		v.mu.Unlock()
		if _, err := v.Verify(ctx, token); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkSignatureOnly is the Ed25519 check alone on a realistic token:
// the floor for BenchmarkVerifyUncached. The difference between the two is
// what the SDK adds (parsing, claim checks, caching), a few microseconds;
// the rest depends on the CPU (GAP-001).
func BenchmarkSignatureOnly(b *testing.B) {
	f := newFakeAuth(b)
	token := f.sign(f.spec())
	i := strings.LastIndexByte(token, '.')
	signed := []byte(token[:i])
	sig, _ := b64.DecodeString(token[i+1:])
	pub := f.edPriv.Public().(ed25519.PublicKey)
	for b.Loop() {
		if !ed25519.Verify(pub, signed, sig) {
			b.Fatal("bad signature")
		}
	}
}

// The uncached path's allocations are a stable proxy for its overhead,
// unlike timings on shared CI machines.
func TestVerifyAllocations(t *testing.T) {
	if raceEnabled {
		t.Skip("the race detector adds allocations")
	}
	f := newFakeAuth(t)
	v, err := NewVerifier(context.Background(), Config{Issuer: f.srv.URL, Audience: testAudience})
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	token := f.sign(f.spec())
	ctx := context.Background()
	uncached := testing.AllocsPerRun(200, func() {
		v.mu.Lock()
		clear(v.verified)
		v.mu.Unlock()
		if _, err := v.Verify(ctx, token); err != nil {
			t.Fatal(err)
		}
	})
	cached := testing.AllocsPerRun(200, func() {
		if _, err := v.Verify(ctx, token); err != nil {
			t.Fatal(err)
		}
	})
	if uncached > 20 || cached > 4 {
		t.Fatalf("allocations per verify: uncached %.0f (max 20), cached %.0f (max 4)", uncached, cached)
	}
}

// flipByte changes one decoded byte of a base64url segment. Editing the
// encoded text directly can decode to the same bytes (padding bits).
func flipByte(segment string) string {
	raw, err := b64.DecodeString(segment)
	if err != nil || len(raw) == 0 {
		panic("flipByte: bad segment")
	}
	raw[len(raw)/2] ^= 0x01
	return b64.EncodeToString(raw)
}

func TestStrictModeKillSwitchAndKeyRevocation(t *testing.T) {
	f := newFakeAuth(t)
	v := f.verifier(t, strict)
	ctx := context.Background()
	waitFor(t, 2*time.Second, "stream connection", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return len(f.streams) == 1 })

	before := f.spec()
	before.iat = time.Now().Add(-time.Minute)
	oldToken := f.sign(before)
	if _, err := v.Verify(ctx, oldToken); err != nil {
		t.Fatal(err)
	}
	// Kill switch: everything issued before the cut-off dies, later tokens live.
	cutoff := time.Now().Truncate(time.Second)
	f.push(fmt.Sprintf("event: global_revoked\ndata: {\"valid_after\":%q}\n\n", cutoff.Format(time.RFC3339Nano)))
	waitFor(t, 5*time.Second, "kill switch", func() bool { _, err := v.Verify(ctx, oldToken); return errors.Is(err, ErrRevoked) })
	after := f.spec()
	after.iat, after.sid = cutoff.Add(time.Second), "sess-after"
	if _, err := v.Verify(ctx, f.sign(after)); err != nil {
		t.Fatalf("token issued after the kill switch: %v", err)
	}

	// Key revocation: tokens from that key die at once, even with a cached signature check.
	es := f.spec()
	es.alg, es.kid, es.sid = "ES256", "ec-1", "sess-ec"
	ecToken := f.sign(es)
	if _, err := v.Verify(ctx, ecToken); err != nil {
		t.Fatal(err)
	}
	f.push("event: key_revoked\ndata: {\"kid\":\"ec-1\"}\n\n")
	waitFor(t, 5*time.Second, "key revocation", func() bool { _, err := v.Verify(ctx, ecToken); return err != nil })
	es.sid = "sess-ec-2"
	if _, err := v.Verify(ctx, f.sign(es)); err == nil {
		t.Fatal("new token from a revoked key accepted")
	}
}

func TestClaimsCarryAssuranceAndImpersonation(t *testing.T) {
	f := newFakeAuth(t)
	v := f.verifier(t)
	s := f.spec()
	s.extra = map[string]any{"acr": "aal2", "act": map[string]any{"sub": "operator-1"}, "org_id": "org-1"}
	c, err := v.Verify(context.Background(), f.sign(s))
	if err != nil || c.ACR != "aal2" || c.ActorID != "operator-1" || !c.Impersonated() || c.OrgID != "org-1" {
		t.Fatalf("claims: %+v %v", c, err)
	}
}

func TestMachineTokens(t *testing.T) {
	f := newFakeAuth(t)
	machine := func(mutate func(*tokenSpec)) string {
		s := f.spec()
		s.sub, s.sid, s.amr = "client-1", "", nil
		s.extra = map[string]any{"client_id": "client-1", "scope": "invoices:read invoices:write"}
		if mutate != nil {
			mutate(&s)
		}
		return f.sign(s)
	}

	// Off by default: a user-facing API never accepts a service as a user.
	if _, err := f.verifier(t).Verify(context.Background(), machine(nil)); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("machine token accepted by default: %v", err)
	}

	v := f.verifier(t, func(c *Config) { c.AcceptMachineTokens = true })
	c, err := v.Verify(context.Background(), machine(nil))
	if err != nil || !c.IsMachine() || c.ClientID != "client-1" || !c.HasScope("invoices:write") || c.HasScope("users:delete") {
		t.Fatalf("machine claims: %+v %v", c, err)
	}
	for name, mutate := range map[string]func(*tokenSpec){
		"client_id differs from sub": func(s *tokenSpec) { s.sub = "client-2" },
		"session and client":         func(s *tokenSpec) { s.sid = "sess-1" },
		"no client and no session":   func(s *tokenSpec) { s.extra = nil },
	} {
		if _, err := v.Verify(context.Background(), machine(mutate)); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
	// Users' tokens still verify, and are not machines.
	if c, err := v.Verify(context.Background(), f.sign(f.spec())); err != nil || c.IsMachine() {
		t.Fatalf("user token: %+v %v", c, err)
	}

	h := v.Middleware()(RequireScope("invoices:write")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })))
	for token, want := range map[string]int{
		machine(nil): 204,
		machine(func(s *tokenSpec) { s.extra["scope"] = "invoices:read" }): 403,
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("RequireScope: %d, want %d", rec.Code, want)
		}
	}
}
