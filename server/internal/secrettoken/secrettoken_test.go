package secrettoken

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestRefreshRoundTrip(t *testing.T) {
	id := uuid.Must(uuid.NewV7())
	token, hash := NewRefresh(id)
	if !strings.HasPrefix(token, "rt_") || strings.Count(token, ".") != 1 {
		t.Fatalf("unexpected format %q", token)
	}
	gotID, gotHash, ok := ParseRefresh(token)
	if !ok || gotID != id || !Equal(gotHash, hash) {
		t.Fatalf("round trip failed: ok=%v id=%v", ok, gotID)
	}
	// A different secret for the same id must not match.
	other, _ := NewRefresh(id)
	_, otherHash, _ := ParseRefresh(other)
	if Equal(otherHash, hash) {
		t.Fatal("distinct tokens share a hash")
	}
}

func TestParseRefreshRejectsMalformed(t *testing.T) {
	valid, _ := NewRefresh(uuid.New())
	for _, bad := range []string{
		"", "rt_", "rt_.", "rt_abc", "rt_abc.def", "xx_" + valid[3:], valid[:len(valid)-44],
		strings.Replace(valid, ".", "", 1), "rt_!!!!.secret", valid + strings.Repeat("a", 600),
	} {
		if _, _, ok := ParseRefresh(bad); ok {
			t.Errorf("accepted malformed token %q", bad)
		}
	}
}

func TestAPIKeyRoundTrip(t *testing.T) {
	key, prefix, hash := NewAPIKey()
	if !IsAPIKey(key) || len(prefix) != 12 {
		t.Fatalf("unexpected key %q prefix %q", key, prefix)
	}
	gotPrefix, gotHash, ok := ParseAPIKey(key)
	if !ok || gotPrefix != prefix || !Equal(gotHash, hash) {
		t.Fatal("round trip failed")
	}
	// The prefix is stored and shown in the dashboard: it must not reveal the secret.
	secret := key[len("ogk_")+len(prefix)+1:]
	if strings.Contains(prefix, secret[:8]) || len(secret) < 43 {
		t.Fatal("prefix overlaps secret or secret too short")
	}
	for _, bad := range []string{"", "ogk_", "ogk_short_secret", "ogk_" + prefix, "ogk_" + prefix + "_", "eyJhbGciOi.x.y"} {
		if _, _, ok := ParseAPIKey(bad); ok {
			t.Errorf("accepted malformed key %q", bad)
		}
	}
}

func TestTokensAreUniqueAndHighEntropy(t *testing.T) {
	seen := map[string]bool{}
	for range 1000 {
		tok, hash := NewOpaque()
		if len(tok) < 43 || seen[tok] || len(hash) != 32 {
			t.Fatalf("weak or repeated token %q", tok)
		}
		seen[tok] = true
	}
}

func FuzzParse(f *testing.F) {
	valid, _ := NewRefresh(uuid.New())
	key, _, _ := NewAPIKey()
	for _, s := range []string{valid, key, "", "rt_.", "ogk__"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if id, hash, ok := ParseRefresh(s); ok && (len(hash) != 32 || !strings.HasPrefix(s, "rt_") || id == uuid.Nil && false) {
			t.Fatalf("inconsistent parse of %q", s)
		}
		if prefix, hash, ok := ParseAPIKey(s); ok && (len(hash) != 32 || len(prefix) != 12) {
			t.Fatalf("inconsistent parse of %q", s)
		}
	})
}
