// Package password hashes and checks user passwords (SEC-1, SEC-2).
package password

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Policy limits (SEC-2): length only, no composition rules.
const (
	MinLength = 10
	MaxLength = 128
)

// Algorithm is the name recorded next to stored hashes.
const Algorithm = "argon2id"

const (
	saltLen = 16
	keyLen  = 32
)

// Policy violations.
var (
	ErrTooShort = fmt.Errorf("password must be at least %d characters", MinLength)
	ErrTooLong  = fmt.Errorf("password must be at most %d characters", MaxLength)
	ErrBreached = errors.New("this password has appeared in a data breach; choose a different one")
)

// Params are the argon2id cost parameters.
type Params struct {
	MemoryKiB   uint32 `json:"m"`
	Iterations  uint32 `json:"t"`
	Parallelism uint8  `json:"p"`
}

// DefaultParams follows SEC-1: m=64 MiB, t=3, p=2.
var DefaultParams = Params{MemoryKiB: 64 * 1024, Iterations: 3, Parallelism: 2}

// Hasher hashes and verifies passwords with argon2id.
type Hasher struct {
	params Params
	// slots bounds concurrent hashes: each one allocates MemoryKiB, so
	// unbounded concurrency would let sign-in traffic exhaust memory.
	slots chan struct{}
	dummy string
}

// NewHasher returns a Hasher using params for new hashes.
func NewHasher(params Params) (*Hasher, error) {
	if params.MemoryKiB < 8*uint32(params.Parallelism) || params.Iterations < 1 || params.Parallelism < 1 {
		return nil, errors.New("password: invalid argon2 parameters")
	}
	h := &Hasher{params: params, slots: make(chan struct{}, max(2, runtime.NumCPU()))}
	dummy, err := h.Hash(context.Background(), "og-auth-dummy-password")
	if err != nil {
		return nil, err
	}
	h.dummy = dummy
	return h, nil
}

// Params returns the parameters used for new hashes.
func (h *Hasher) Params() Params { return h.params }

// Hash returns the PHC-encoded argon2id hash of password with a fresh salt.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("password: generate salt: %w", err)
	}
	key, err := h.derive(ctx, password, salt, h.params, keyLen)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version,
		h.params.MemoryKiB, h.params.Iterations, h.params.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// Verify reports whether password matches encoded. needsRehash is true when
// the hash matched but was produced with parameters other than the current
// ones, so the caller should store a fresh hash (transparent upgrade).
func (h *Hasher) Verify(ctx context.Context, password, encoded string) (ok, needsRehash bool, err error) {
	params, salt, want, err := decode(encoded)
	if err != nil {
		return false, false, err
	}
	got, err := h.derive(ctx, password, salt, params, uint32(len(want))) //nolint:gosec // length bounded by decode
	if err != nil {
		return false, false, err
	}
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return false, false, nil
	}
	return true, params != h.params || len(want) != keyLen, nil
}

// VerifyDummy spends the same time as a real verification. Call it when the
// account does not exist so sign-in timing does not reveal that (SEC-5).
func (h *Hasher) VerifyDummy(ctx context.Context, password string) {
	_, _, _ = h.Verify(ctx, password, h.dummy)
}

func (h *Hasher) derive(ctx context.Context, password string, salt []byte, p Params, n uint32) ([]byte, error) {
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return argon2.IDKey([]byte(password), salt, p.Iterations, p.MemoryKiB, p.Parallelism, n), nil
}

// decode parses a PHC string. Cost parameters are bounded so a tampered or
// imported hash cannot make verification arbitrarily expensive.
func decode(encoded string) (Params, []byte, []byte, error) {
	errInvalid := errors.New("password: invalid hash encoding")
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return Params{}, nil, nil, errInvalid
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return Params{}, nil, nil, errInvalid
	}
	var p Params
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.MemoryKiB, &p.Iterations, &p.Parallelism); err != nil {
		return Params{}, nil, nil, errInvalid
	}
	if p.MemoryKiB < 8 || p.MemoryKiB > 1<<21 || p.Iterations < 1 || p.Iterations > 20 || p.Parallelism < 1 || p.Parallelism > 16 {
		return Params{}, nil, nil, errInvalid
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return Params{}, nil, nil, errInvalid
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) < 16 || len(key) > 128 {
		return Params{}, nil, nil, errInvalid
	}
	return p, salt, key, nil
}

// CheckPolicy enforces the length policy. Length is counted in characters,
// not bytes, so non-Latin passwords are not penalised.
func CheckPolicy(password string) error {
	switch n := utf8.RuneCountInString(password); {
	case n < MinLength:
		return ErrTooShort
	case n > MaxLength || len(password) > 4*MaxLength:
		return ErrTooLong
	}
	return nil
}
