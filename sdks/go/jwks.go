package ogauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"
)

const (
	// jwksTTL is how long a fetched key set is used before a background
	// refresh. Og-Auth publishes a new key long before it starts signing,
	// so a routine rotation never causes a miss.
	jwksTTL = 5 * time.Minute
	// jwksMinInterval bounds refetches triggered by unknown key IDs, so
	// tokens with random kids cannot be used to hammer Og-Auth.
	jwksMinInterval = 10 * time.Second
	maxJWKSBytes    = 1 << 20
)

type publicKey struct {
	alg string
	ed  ed25519.PublicKey
	ec  *ecdsa.PublicKey
}

type keySet struct {
	url    string
	client *http.Client

	mu        sync.RWMutex
	keys      map[string]publicKey
	revoked   map[string]bool
	fetchedAt time.Time
	lastTry   time.Time
	fetching  sync.Mutex
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func parseJWK(k jwk) (publicKey, error) {
	if k.Kid == "" || (k.Use != "" && k.Use != "sig") {
		return publicKey{}, errors.New("key without kid or not for signatures")
	}
	x, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil {
		return publicKey{}, errors.New("bad x coordinate")
	}
	switch {
	case k.Kty == "OKP" && k.Crv == "Ed25519" && len(x) == ed25519.PublicKeySize:
		return publicKey{alg: "EdDSA", ed: ed25519.PublicKey(x)}, nil
	case k.Kty == "EC" && k.Crv == "P-256":
		y, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil || len(x) != 32 || len(y) != 32 {
			return publicKey{}, errors.New("bad P-256 coordinates")
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		if _, err := pub.ECDH(); err != nil { // rejects points that are not on the curve
			return publicKey{}, errors.New("P-256 point is not on the curve")
		}
		return publicKey{alg: "ES256", ec: pub}, nil
	}
	return publicKey{}, fmt.Errorf("unsupported key type %s/%s", k.Kty, k.Crv)
}

// fetch downloads the key set. Unusable keys are skipped rather than
// failing the whole set, so a future key type does not break verification.
func (ks *keySet) fetch(ctx context.Context) error {
	ks.fetching.Lock()
	defer ks.fetching.Unlock()

	ks.mu.Lock()
	ks.lastTry = time.Now()
	ks.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ks.url, nil)
	if err != nil {
		return err
	}
	res, err := ks.client.Do(req)
	if err != nil {
		return fmt.Errorf("ogauth: fetch JWKS: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("ogauth: fetch JWKS: status %d", res.StatusCode)
	}
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, maxJWKSBytes)).Decode(&doc); err != nil {
		return fmt.Errorf("ogauth: decode JWKS: %w", err)
	}
	keys := make(map[string]publicKey, len(doc.Keys))
	ks.mu.RLock()
	for _, k := range doc.Keys {
		if pk, err := parseJWK(k); err == nil && !ks.revoked[k.Kid] {
			keys[k.Kid] = pk
		}
	}
	ks.mu.RUnlock()
	if len(keys) == 0 {
		return errors.New("ogauth: JWKS contains no usable keys")
	}
	ks.mu.Lock()
	ks.keys, ks.fetchedAt = keys, time.Now()
	ks.mu.Unlock()
	return nil
}

// get returns the key for kid. It never blocks on the network when the key
// is cached: stale sets are refreshed in the background, and an unknown kid
// triggers at most one fetch per jwksMinInterval.
func (ks *keySet) get(ctx context.Context, kid string) (publicKey, bool) {
	ks.mu.RLock()
	key, ok := ks.keys[kid]
	stale := time.Since(ks.fetchedAt) > jwksTTL
	canTry := time.Since(ks.lastTry) > jwksMinInterval
	ks.mu.RUnlock()

	if ok {
		if stale && canTry {
			go func() {
				bg, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_ = ks.fetch(bg) // keep serving the cached keys if Og-Auth is down
			}()
		}
		return key, true
	}
	if !canTry {
		return publicKey{}, false
	}
	if err := ks.fetch(ctx); err != nil {
		return publicKey{}, false
	}
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	key, ok = ks.keys[kid]
	return key, ok
}

// revoke drops a key withdrawn by Og-Auth (REV-8). It stays refused even if
// a stale JWKS response still lists it.
func (ks *keySet) revoke(kid string) {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.revoked == nil {
		ks.revoked = map[string]bool{}
	}
	ks.revoked[kid] = true
	delete(ks.keys, kid)
}

func (ks *keySet) isRevoked(kid string) bool {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.revoked[kid]
}
