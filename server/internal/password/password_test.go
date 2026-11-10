package password

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Cheap parameters keep the suite fast; production defaults are asserted separately.
var testParams = Params{MemoryKiB: 64, Iterations: 1, Parallelism: 1}

func newHasher(t *testing.T, p Params) *Hasher {
	t.Helper()
	h, err := NewHasher(p)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestDefaultParamsMatchPRD(t *testing.T) {
	if DefaultParams != (Params{MemoryKiB: 65536, Iterations: 3, Parallelism: 2}) {
		t.Fatalf("SEC-1 requires m=64MiB,t=3,p=2; got %+v", DefaultParams)
	}
}

func TestHashAndVerify(t *testing.T) {
	h := newHasher(t, testParams)
	ctx := context.Background()
	encoded, err := h.Hash(ctx, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(encoded, "$argon2id$v=19$m=64,t=1,p=1$") || strings.Contains(encoded, "correct horse") {
		t.Fatalf("unexpected encoding %q", encoded)
	}
	if ok, rehash, err := h.Verify(ctx, "correct horse battery", encoded); !ok || rehash || err != nil {
		t.Fatalf("verify: ok=%v rehash=%v err=%v", ok, rehash, err)
	}
	if ok, _, err := h.Verify(ctx, "correct horse batterY", encoded); ok || err != nil {
		t.Fatalf("wrong password accepted (err=%v)", err)
	}
	again, _ := h.Hash(ctx, "correct horse battery")
	if again == encoded {
		t.Fatal("salt reused: two hashes of the same password are identical")
	}
}

func TestVerifyFlagsRehashWhenParamsChange(t *testing.T) {
	ctx := context.Background()
	old := newHasher(t, testParams)
	encoded, _ := old.Hash(ctx, "a-long-enough-password")
	stronger := newHasher(t, Params{MemoryKiB: 128, Iterations: 2, Parallelism: 1})
	ok, rehash, err := stronger.Verify(ctx, "a-long-enough-password", encoded)
	if !ok || !rehash || err != nil {
		t.Fatalf("ok=%v rehash=%v err=%v", ok, rehash, err)
	}
	if ok, rehash, _ := stronger.Verify(ctx, "wrong-password-here", encoded); ok || rehash {
		t.Fatal("rehash must only be signalled for a correct password")
	}
}

func TestVerifyRejectsMalformedAndHostileHashes(t *testing.T) {
	h := newHasher(t, testParams)
	for _, bad := range []string{
		"", "plaintext", "$2a$10$abcdefghijklmnopqrstuv", "$argon2i$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=18$m=64,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=4294967295,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA", // memory bomb
		"$argon2id$v=19$m=64,t=4000000,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",   // CPU bomb
		"$argon2id$v=19$m=64,t=1,p=1$!!!$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$",
	} {
		if ok, _, err := h.Verify(context.Background(), "whatever-password", bad); ok || err == nil {
			t.Errorf("hash %q: ok=%v err=%v, want rejection", bad, ok, err)
		}
	}
}

func TestVerifyHonoursCancellation(t *testing.T) {
	h := newHasher(t, testParams)
	for range cap(h.slots) {
		h.slots <- struct{}{} // saturate
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.Hash(ctx, "a-long-enough-password"); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
}

func TestCheckPolicy(t *testing.T) {
	cases := map[string]error{
		"short":                   ErrTooShort,
		"123456789":               ErrTooShort,
		"1234567890":              nil,
		"no composition rules ok": nil,
		"пароль-длинный":          nil,         // 14 characters, 27 bytes
		"密码密码密码密码密":               ErrTooShort, // 9 characters
		strings.Repeat("a", 128):  nil,
		strings.Repeat("a", 129):  ErrTooLong,
		strings.Repeat("密", 128):  nil,
	}
	for pw, want := range cases {
		if got := CheckPolicy(pw); !errors.Is(got, want) {
			t.Errorf("CheckPolicy(%q) = %v, want %v", pw, got, want)
		}
	}
}

func TestHIBP(t *testing.T) {
	sum := sha1.Sum([]byte("password123"))
	digest := strings.ToUpper(hex.EncodeToString(sum[:]))
	var gotPath, gotPadding string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotPadding = r.URL.Path, r.Header.Get("Add-Padding")
		fmt.Fprintf(w, "0000000000000000000000000000000000A:3\r\n%s:42\r\n%s:0\r\n",
			digest[5:], strings.Repeat("F", 35))
	}))
	defer srv.Close()
	h := HIBP{BaseURL: srv.URL}

	breached, err := h.Breached(context.Background(), "password123")
	if err != nil || !breached {
		t.Fatalf("breached=%v err=%v", breached, err)
	}
	// k-anonymity: only the 5-character prefix leaves the process.
	if gotPath != "/range/"+digest[:5] || strings.Contains(gotPath, digest[5:]) || gotPadding != "true" {
		t.Fatalf("request path=%q padding=%q", gotPath, gotPadding)
	}
	if breached, err := h.Breached(context.Background(), "a-unique-unbreached-password"); err != nil || breached {
		t.Fatalf("clean password: breached=%v err=%v", breached, err)
	}
}

func TestHIBPIgnoresPaddingAndReportsOutage(t *testing.T) {
	sum := sha1.Sum([]byte("padded-entry-pw"))
	digest := strings.ToUpper(hex.EncodeToString(sum[:]))
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		fmt.Fprintf(w, "%s:0\r\n", digest[5:]) // padding row: count 0
	}))
	h := HIBP{BaseURL: srv.URL}
	if breached, err := h.Breached(context.Background(), "padded-entry-pw"); breached || err != nil {
		t.Fatalf("padding row treated as breach: %v %v", breached, err)
	}
	status = http.StatusServiceUnavailable
	if _, err := h.Breached(context.Background(), "padded-entry-pw"); err == nil {
		t.Fatal("want error on non-200")
	}
	srv.Close()
	_, err := h.Breached(context.Background(), "padded-entry-pw")
	if err == nil || strings.Contains(err.Error(), "padded-entry-pw") || strings.Contains(err.Error(), digest[:5]) {
		t.Fatalf("outage error missing or leaks input: %v", err)
	}
}
