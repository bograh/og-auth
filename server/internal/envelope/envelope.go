// Package envelope implements envelope encryption for secrets at rest
// (SEC-12): TOTP seeds, OAuth client secrets and signing private keys.
//
// Each value is sealed with its own random AES-256-GCM data key (DEK). The
// DEK is wrapped by a key-encryption key (KEK) held by a KeyProvider — a
// local master key today, a KMS later — and stored next to the ciphertext.
// Rotating the KEK therefore only requires re-wrapping DEKs.
package envelope

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	formatV1 = 1
	dekSize  = 32
	// KeySize is the required KEK length for the local provider.
	KeySize = 32
)

// ErrDecrypt is returned for every decryption failure. It is deliberately
// uninformative: callers must not learn whether the key, the ciphertext or
// the associated data was wrong.
var ErrDecrypt = errors.New("envelope: decryption failed")

// KeyProvider wraps and unwraps data keys with a key-encryption key.
type KeyProvider interface {
	// KeyID identifies the KEK currently used for wrapping.
	KeyID() string
	// Wrap encrypts a data key under the current KEK.
	Wrap(ctx context.Context, dek []byte) ([]byte, error)
	// Unwrap decrypts a data key that was wrapped under the KEK keyID.
	Unwrap(ctx context.Context, keyID string, wrapped []byte) ([]byte, error)
}

// Sealer encrypts and decrypts values using envelope encryption.
type Sealer struct {
	kp KeyProvider
}

// New returns a Sealer backed by kp.
func New(kp KeyProvider) *Sealer { return &Sealer{kp: kp} }

// Seal encrypts plaintext. aad is authenticated but not encrypted and must be
// supplied again to Open; bind it to where the value lives (for example
// "signing_keys:<kid>") so a ciphertext cannot be moved to another row.
//
// Layout: version(1) | len(keyID)(1) | keyID | len(wrappedDEK)(2) | wrappedDEK | nonce(12) | ciphertext+tag
func (s *Sealer) Seal(ctx context.Context, plaintext, aad []byte) ([]byte, error) {
	dek := make([]byte, dekSize)
	if _, err := rand.Read(dek); err != nil {
		return nil, fmt.Errorf("envelope: generate data key: %w", err)
	}
	defer clear(dek)

	wrapped, err := s.kp.Wrap(ctx, dek)
	if err != nil {
		return nil, fmt.Errorf("envelope: wrap data key: %w", err)
	}
	keyID := s.kp.KeyID()
	if len(keyID) > 0xff || len(wrapped) > 0xffff {
		return nil, errors.New("envelope: key id or wrapped key too long")
	}

	gcm, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("envelope: generate nonce: %w", err)
	}

	out := make([]byte, 0, 2+len(keyID)+2+len(wrapped)+len(nonce)+len(plaintext)+gcm.Overhead())
	out = append(out, formatV1, byte(len(keyID))) //nolint:gosec // length checked above
	out = append(out, keyID...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(wrapped))) //nolint:gosec // length checked above
	out = append(out, wrapped...)
	out = append(out, nonce...)
	return gcm.Seal(out, nonce, plaintext, aad), nil
}

// Open decrypts a value produced by Seal with the same aad.
func (s *Sealer) Open(ctx context.Context, sealed, aad []byte) ([]byte, error) {
	if len(sealed) < 2 || sealed[0] != formatV1 {
		return nil, ErrDecrypt
	}
	rest := sealed[2:]
	idLen := int(sealed[1])
	if len(rest) < idLen+2 {
		return nil, ErrDecrypt
	}
	keyID, rest := string(rest[:idLen]), rest[idLen:]
	wrappedLen := int(binary.BigEndian.Uint16(rest))
	rest = rest[2:]
	if len(rest) < wrappedLen {
		return nil, ErrDecrypt
	}
	wrapped, rest := rest[:wrappedLen], rest[wrappedLen:]

	dek, err := s.kp.Unwrap(ctx, keyID, wrapped)
	if err != nil {
		return nil, ErrDecrypt
	}
	defer clear(dek)

	gcm, err := newGCM(dek)
	if err != nil {
		return nil, ErrDecrypt
	}
	if len(rest) < gcm.NonceSize()+gcm.Overhead() {
		return nil, ErrDecrypt
	}
	plaintext, err := gcm.Open(nil, rest[:gcm.NonceSize()], rest[gcm.NonceSize():], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plaintext, nil
}

// LocalKeyProvider wraps data keys with an AES-256-GCM master key held in
// process memory (supplied via OGAUTH_MASTER_KEY).
type LocalKeyProvider struct {
	id  string
	gcm cipher.AEAD
}

// NewLocalKeyProvider builds a provider from a 32-byte master key.
func NewLocalKeyProvider(masterKey []byte) (*LocalKeyProvider, error) {
	if len(masterKey) != KeySize {
		return nil, fmt.Errorf("envelope: master key must be %d bytes", KeySize)
	}
	gcm, err := newGCM(masterKey)
	if err != nil {
		return nil, err
	}
	// The ID is a truncated hash of a hash-domain-separated key: enough to
	// tell master keys apart ("wrong key" vs "corrupt data") while revealing
	// nothing useful about a 256-bit random key.
	sum := sha256.Sum256(append([]byte("og-auth/envelope/key-id/v1\x00"), masterKey...))
	return &LocalKeyProvider{id: "local:" + hex.EncodeToString(sum[:6]), gcm: gcm}, nil
}

// KeyID implements KeyProvider.
func (p *LocalKeyProvider) KeyID() string { return p.id }

// Wrap implements KeyProvider.
func (p *LocalKeyProvider) Wrap(_ context.Context, dek []byte) ([]byte, error) {
	nonce := make([]byte, p.gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("envelope: generate nonce: %w", err)
	}
	return p.gcm.Seal(nonce, nonce, dek, []byte(p.id)), nil
}

// Unwrap implements KeyProvider.
func (p *LocalKeyProvider) Unwrap(_ context.Context, keyID string, wrapped []byte) ([]byte, error) {
	if keyID != p.id {
		return nil, fmt.Errorf("envelope: value was encrypted with master key %q, but %q is configured", keyID, p.id)
	}
	n := p.gcm.NonceSize()
	if len(wrapped) < n+p.gcm.Overhead() {
		return nil, ErrDecrypt
	}
	dek, err := p.gcm.Open(nil, wrapped[:n], wrapped[n:], []byte(p.id))
	if err != nil {
		return nil, ErrDecrypt
	}
	return dek, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("envelope: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("envelope: %w", err)
	}
	return gcm, nil
}
