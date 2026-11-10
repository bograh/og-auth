package password

import (
	"context"
	"encoding/base64"
	"fmt"
	"testing"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
)

func TestVerifyImportedHashes(t *testing.T) {
	h := newHasher(t, testParams)
	ctx := context.Background()
	const pw = "imported-password-1"

	bc, _ := bcrypt.GenerateFromPassword([]byte(pw), 4)
	salt := []byte("0123456789abcdef")
	key, _ := scrypt.Key([]byte(pw), salt, 1<<10, 8, 1, 32)
	sc := fmt.Sprintf("$scrypt$ln=10,r=8,p=1$%s$%s", base64.RawStdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(key))
	argon, _ := newHasher(t, Params{MemoryKiB: 128, Iterations: 1, Parallelism: 1}).Hash(ctx, pw)

	for _, tc := range []struct{ alg, hash string }{{"bcrypt", string(bc)}, {"scrypt", sc}, {"argon2id", argon}} {
		if _, err := ValidateImported(tc.alg, tc.hash); err != nil {
			t.Fatalf("%s: ValidateImported: %v", tc.alg, err)
		}
		ok, rehash, err := h.VerifyAny(ctx, tc.alg, pw, tc.hash)
		if !ok || !rehash || err != nil {
			t.Errorf("%s: right password: ok=%v rehash=%v err=%v (imported hashes must be upgraded)", tc.alg, ok, rehash, err)
		}
		if ok, _, _ := h.VerifyAny(ctx, tc.alg, "wrong-password-1", tc.hash); ok {
			t.Errorf("%s: wrong password accepted", tc.alg)
		}
	}
}

func TestImportedHashCostsAreBounded(t *testing.T) {
	expensive, _ := bcrypt.GenerateFromPassword([]byte("x"), bcrypt.MinCost)
	// Rewrite the cost field: $2a$04$… → $2a$31$…
	b := []byte(string(expensive))
	b[4], b[5] = '3', '1'
	for name, tc := range map[string]struct{ alg, hash string }{
		"bcrypt cost 31":     {"bcrypt", string(b)},
		"scrypt N=2^30":      {"scrypt", "$scrypt$ln=30,r=8,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"},
		"md5":                {"md5", "5f4dcc3b5aa765d61d8327deb882cf99"},
		"garbage bcrypt":     {"bcrypt", "not-a-hash"},
		"garbage scrypt":     {"scrypt", "$scrypt$nope"},
		"argon2 memory bomb": {"argon2id", "$argon2id$v=19$m=4294967295,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"},
	} {
		if _, err := ValidateImported(tc.alg, tc.hash); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
