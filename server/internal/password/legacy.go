package password

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
)

// Algorithms accepted for imported hashes (USR-7). Imported hashes are
// upgraded to argon2id the first time the user signs in.
const (
	AlgorithmBcrypt = "bcrypt"
	AlgorithmScrypt = "scrypt"
)

// Bounds on imported hash costs, so a hostile import cannot make every
// sign-in attempt for an account arbitrarily expensive.
const (
	maxBcryptCost = 14
	maxScryptLogN = 20
)

// ValidateImported checks an imported hash is well-formed and its cost is
// within bounds. The returned algorithm is normalised.
func ValidateImported(algorithm, encoded string) (string, error) {
	switch strings.ToLower(algorithm) {
	case Algorithm:
		_, _, _, err := decode(encoded)
		return Algorithm, err
	case AlgorithmBcrypt:
		cost, err := bcrypt.Cost([]byte(encoded))
		if err != nil {
			return "", errors.New("password: invalid bcrypt hash")
		}
		if cost > maxBcryptCost {
			return "", fmt.Errorf("password: bcrypt cost %d exceeds the maximum of %d", cost, maxBcryptCost)
		}
		return AlgorithmBcrypt, nil
	case AlgorithmScrypt:
		_, err := parseScrypt(encoded)
		return AlgorithmScrypt, err
	}
	return "", fmt.Errorf("password: unsupported algorithm %q (use argon2id, bcrypt or scrypt)", algorithm)
}

type scryptHash struct {
	logN, r, p int
	salt, key  []byte
}

// parseScrypt reads "$scrypt$ln=<log2 N>,r=<r>,p=<p>$<salt>$<hash>" with
// standard base64 (padding optional) for salt and hash.
func parseScrypt(encoded string) (scryptHash, error) {
	errInvalid := errors.New("password: invalid scrypt hash; expected $scrypt$ln=..,r=..,p=..$<salt>$<hash>")
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[1] != "scrypt" {
		return scryptHash{}, errInvalid
	}
	var h scryptHash
	if _, err := fmt.Sscanf(parts[2], "ln=%d,r=%d,p=%d", &h.logN, &h.r, &h.p); err != nil {
		return scryptHash{}, errInvalid
	}
	if h.logN < 1 || h.logN > maxScryptLogN || h.r < 1 || h.r > 32 || h.p < 1 || h.p > 16 {
		return scryptHash{}, errors.New("password: scrypt parameters out of range")
	}
	dec := func(s string) ([]byte, error) {
		return base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	}
	var err1, err2 error
	h.salt, err1 = dec(parts[3])
	h.key, err2 = dec(parts[4])
	if err1 != nil || err2 != nil || len(h.salt) == 0 || len(h.key) < 16 {
		return scryptHash{}, errInvalid
	}
	return h, nil
}

// VerifyAny checks password against a stored hash of any supported
// algorithm. needsRehash is true whenever the hash is not argon2id with the
// current parameters, so the caller can upgrade it on successful sign-in.
func (h *Hasher) VerifyAny(ctx context.Context, algorithm, password, encoded string) (ok, needsRehash bool, err error) {
	switch algorithm {
	case "", Algorithm:
		return h.Verify(ctx, password, encoded)
	case AlgorithmBcrypt:
		if _, err := ValidateImported(AlgorithmBcrypt, encoded); err != nil {
			return false, false, err
		}
		err := h.withSlot(ctx, func() error { return bcrypt.CompareHashAndPassword([]byte(encoded), []byte(password)) })
		switch {
		case errors.Is(err, bcrypt.ErrMismatchedHashAndPassword):
			return false, false, nil
		case err != nil:
			return false, false, err
		}
		return true, true, nil
	case AlgorithmScrypt:
		sh, err := parseScrypt(encoded)
		if err != nil {
			return false, false, err
		}
		var key []byte
		if err := h.withSlot(ctx, func() (err error) {
			key, err = scrypt.Key([]byte(password), sh.salt, 1<<sh.logN, sh.r, sh.p, len(sh.key))
			return err
		}); err != nil {
			return false, false, err
		}
		return subtle.ConstantTimeCompare(key, sh.key) == 1, true, nil
	}
	return false, false, fmt.Errorf("password: unsupported algorithm %q", algorithm)
}

func (h *Hasher) withSlot(ctx context.Context, fn func() error) error {
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	case <-ctx.Done():
		return ctx.Err()
	}
	return fn()
}
