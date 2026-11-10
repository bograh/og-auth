// Package secrettoken generates and parses the opaque credentials Og-Auth
// hands out: refresh tokens, API keys and single-use verification tokens.
//
// Every token carries at least 256 bits of entropy from crypto/rand, is
// stored only as a SHA-256 hash and is compared in constant time (SEC-6). A
// fast hash is appropriate because the inputs are not guessable.
package secrettoken

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"strings"

	"github.com/google/uuid"
)

const (
	secretBytes   = 32
	refreshPrefix = "rt_"
	apiKeyPrefix  = "ogk_"
	// maxTokenLen bounds parsing work on attacker-supplied input.
	maxTokenLen = 512
)

var b64 = base64.RawURLEncoding

func randomString(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic("secrettoken: crypto/rand failed: " + err.Error()) // unrecoverable
	}
	return b64.EncodeToString(buf)
}

// Hash returns the SHA-256 digest stored in place of a token.
func Hash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// Equal compares two digests in constant time.
func Equal(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

// NewOpaque returns a random token and its hash, for verification, reset and
// MFA-challenge tokens that are looked up by hash.
func NewOpaque() (token string, hash []byte) {
	token = randomString(secretBytes)
	return token, Hash(token)
}

// NewRefresh returns a refresh token "rt_<id>.<secret>" for the row id, and
// the hash of its secret. The id makes lookup an index hit; only the secret
// authenticates.
func NewRefresh(id uuid.UUID) (token string, secretHash []byte) {
	secret := randomString(secretBytes)
	return refreshPrefix + b64.EncodeToString(id[:]) + "." + secret, Hash(secret)
}

// ParseRefresh splits a refresh token into its row id and secret hash.
func ParseRefresh(token string) (id uuid.UUID, secretHash []byte, ok bool) {
	if len(token) > maxTokenLen || !strings.HasPrefix(token, refreshPrefix) {
		return uuid.Nil, nil, false
	}
	idPart, secret, found := strings.Cut(token[len(refreshPrefix):], ".")
	if !found || secret == "" {
		return uuid.Nil, nil, false
	}
	raw, err := b64.DecodeString(idPart)
	if err != nil || len(raw) != len(id) {
		return uuid.Nil, nil, false
	}
	return uuid.UUID(raw), Hash(secret), true
}

// NewAPIKey returns an API key "ogk_<prefix>_<secret>", its non-secret
// lookup prefix and the hash of its secret.
func NewAPIKey() (key, prefix string, secretHash []byte) {
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		panic("secrettoken: crypto/rand failed: " + err.Error())
	}
	prefix = hex.EncodeToString(buf)
	secret := randomString(secretBytes)
	return apiKeyPrefix + prefix + "_" + secret, prefix, Hash(secret)
}

// ParseAPIKey splits an API key into its lookup prefix and secret hash.
func ParseAPIKey(key string) (prefix string, secretHash []byte, ok bool) {
	if len(key) > maxTokenLen || !strings.HasPrefix(key, apiKeyPrefix) {
		return "", nil, false
	}
	prefix, secret, found := strings.Cut(key[len(apiKeyPrefix):], "_")
	if !found || len(prefix) != 12 || secret == "" {
		return "", nil, false
	}
	return prefix, Hash(secret), true
}

// IsAPIKey reports whether a bearer credential is shaped like an API key
// rather than a JWT access token.
func IsAPIKey(credential string) bool { return strings.HasPrefix(credential, apiKeyPrefix) }
