// Package keys manages the JWT signing keys: generation, storage encrypted
// at rest, rotation with overlap (SEC-11), and the public JWKS.
//
// Lifecycle: next -> active -> retired. The successor ("next") is published
// in the JWKS before it ever signs, so resource servers have it cached by the
// time it activates; a retired key stays published until every token it
// signed has expired.
package keys

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/envelope"
)

// Supported signing algorithms.
const (
	AlgEdDSA = "EdDSA"
	AlgES256 = "ES256"
)

const (
	statusNext   = "next"
	statusActive = "active"

	// advisoryLockID serialises bootstrap and rotation across nodes.
	advisoryLockID int64 = 0x06A7_5167_4B45_5953 // "og" + "SIGKEYS"

	// cacheTTL bounds how long a node keeps serving a cached JWKS or signing
	// with a cached key after another node rotates. Safe because the new
	// active key was already published as "next" and the old one stays
	// published as "retired".
	cacheTTL = 30 * time.Second

	// clockSkew is added to the retired-key publication window.
	clockSkew = 2 * time.Minute
)

// ErrNoActiveKey means Bootstrap has not been run.
var ErrNoActiveKey = errors.New("keys: no active signing key; run bootstrap")

// SigningKey is the active private key, ready to sign access tokens.
type SigningKey struct {
	KID    string
	Alg    string
	Signer crypto.Signer
}

// Options configures a Manager.
type Options struct {
	// Alg is the algorithm for newly generated keys: EdDSA (default) or ES256.
	Alg string
	// AccessTokenTTL is the longest lifetime of any token a key signs; a
	// retired key stays in the JWKS for this long (plus clock skew).
	AccessTokenTTL time.Duration
	// Now is the clock; defaults to time.Now.
	Now func() time.Time
}

// Manager owns the signing key lifecycle.
type Manager struct {
	pool   *pgxpool.Pool
	q      *dbgen.Queries
	sealer *envelope.Sealer
	opts   Options

	mu       sync.Mutex
	jwks     *jose.JSONWebKeySet
	jwksAt   time.Time
	signer   *SigningKey
	signerAt time.Time
	// refreshing is set while a background reload of the signer runs.
	refreshing bool
}

// NewManager returns a Manager. Call Bootstrap before serving.
func NewManager(pool *pgxpool.Pool, sealer *envelope.Sealer, opts Options) (*Manager, error) {
	if opts.Alg == "" {
		opts.Alg = AlgEdDSA
	}
	if opts.Alg != AlgEdDSA && opts.Alg != AlgES256 {
		return nil, fmt.Errorf("keys: unsupported algorithm %q", opts.Alg)
	}
	if opts.AccessTokenTTL <= 0 {
		return nil, errors.New("keys: AccessTokenTTL must be positive")
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Manager{pool: pool, q: dbgen.New(pool), sealer: sealer, opts: opts}, nil
}

// Bootstrap ensures an active key and a successor exist. It is idempotent
// and safe to call concurrently from several nodes.
func (m *Manager) Bootstrap(ctx context.Context) error {
	err := m.inLockedTx(ctx, func(q *dbgen.Queries) error {
		now := m.opts.Now()
		if _, err := q.GetSigningKeyByStatus(ctx, statusActive); errors.Is(err, pgx.ErrNoRows) {
			if _, err := m.insertNew(ctx, q, statusActive, now); err != nil {
				return err
			}
		} else if err != nil {
			return fmt.Errorf("keys: load active key: %w", err)
		}
		if _, err := q.GetSigningKeyByStatus(ctx, statusNext); errors.Is(err, pgx.ErrNoRows) {
			if _, err := m.insertNew(ctx, q, statusNext, now); err != nil {
				return err
			}
		} else if err != nil {
			return fmt.Errorf("keys: load next key: %w", err)
		}
		return nil
	})
	m.reload(ctx)
	return err
}

// Rotate retires the active key, activates its successor and generates a new
// successor. It returns the kid of the newly active key.
func (m *Manager) Rotate(ctx context.Context) (string, error) {
	var activeKID string
	err := m.inLockedTx(ctx, func(q *dbgen.Queries) (err error) {
		activeKID, err = m.rotateLocked(ctx, q)
		return err
	})
	m.reload(ctx)
	return activeKID, err
}

func (m *Manager) rotateLocked(ctx context.Context, q *dbgen.Queries) (string, error) {
	now := m.opts.Now()
	// Retire first: at most one key may be active at any instant.
	if _, err := q.RetireActiveSigningKey(ctx, &now); err != nil {
		return "", fmt.Errorf("keys: retire active key: %w", err)
	}
	kid, err := q.ActivateNextSigningKey(ctx, &now)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// No successor was staged (never bootstrapped): activate a fresh key.
		if kid, err = m.insertNew(ctx, q, statusActive, now); err != nil {
			return "", err
		}
	case err != nil:
		return "", fmt.Errorf("keys: activate next key: %w", err)
	}
	_, err = m.insertNew(ctx, q, statusNext, now)
	return kid, err
}

// RotateIfDue rotates when the active key has been signing for at least
// interval (SEC-11). It reports whether a rotation happened. Safe to call
// from several nodes: only one of them rotates.
func (m *Manager) RotateIfDue(ctx context.Context, interval time.Duration) (bool, error) {
	row, err := m.q.GetSigningKeyByStatus(ctx, statusActive)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrNoActiveKey
	} else if err != nil {
		return false, fmt.Errorf("keys: load active key: %w", err)
	}
	activated := row.CreatedAt
	if row.ActivatedAt != nil {
		activated = *row.ActivatedAt
	}
	if m.opts.Now().Sub(activated) < interval {
		return false, nil
	}
	rotated := false
	err = m.inLockedTx(ctx, func(q *dbgen.Queries) error {
		// Re-check under the lock: another node may have just rotated.
		current, err := q.GetSigningKeyByStatus(ctx, statusActive)
		if err != nil {
			return fmt.Errorf("keys: load active key: %w", err)
		}
		if current.Kid != row.Kid {
			return nil
		}
		rotated = true
		_, err = m.rotateLocked(ctx, q)
		return err
	})
	m.reload(ctx)
	return rotated, err
}

// KeyInfo describes a signing key, without key material.
type KeyInfo = dbgen.ListSigningKeysRow

// List returns every signing key and its lifecycle state.
func (m *Manager) List(ctx context.Context) ([]KeyInfo, error) {
	keys, err := m.q.ListSigningKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("keys: list: %w", err)
	}
	return keys, nil
}

// ErrUnknownKey is returned when revoking a key that does not exist.
var ErrUnknownKey = errors.New("keys: no such key")

// Revoke withdraws a compromised key (REV-8): it leaves the JWKS at once,
// so every token it signed stops verifying. If it is the active key, a
// rotation happens first so signing continues with a fresh key.
func (m *Manager) Revoke(ctx context.Context, kid string) error {
	err := m.inLockedTx(ctx, func(q *dbgen.Queries) error {
		active, err := q.GetSigningKeyByStatus(ctx, statusActive)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("keys: load active key: %w", err)
		}
		if err == nil && active.Kid == kid {
			if _, err := m.rotateLocked(ctx, q); err != nil {
				return err
			}
		}
		next, err := q.GetSigningKeyByStatus(ctx, statusNext)
		if err == nil && next.Kid == kid {
			// Revoking the successor: stage a replacement.
			defer func() { _, _ = m.insertNew(ctx, q, statusNext, m.opts.Now()) }()
		}
		now := m.opts.Now()
		n, err := q.RevokeSigningKey(ctx, dbgen.RevokeSigningKeyParams{Kid: kid, Now: &now})
		if err != nil {
			return fmt.Errorf("keys: revoke: %w", err)
		}
		if n == 0 {
			return ErrUnknownKey
		}
		return nil
	})
	m.reload(ctx)
	return err
}

// RevokedSince lists keys revoked at or after since.
func (m *Manager) RevokedSince(ctx context.Context, since time.Time) ([]dbgen.ListRevokedKeysSinceRow, error) {
	rows, err := m.q.ListRevokedKeysSince(ctx, &since)
	if err != nil {
		return nil, fmt.Errorf("keys: list revoked: %w", err)
	}
	return rows, nil
}

// JWKS returns the public keys resource servers need to verify tokens.
func (m *Manager) JWKS(ctx context.Context) (*jose.JSONWebKeySet, error) {
	m.mu.Lock()
	now := m.opts.Now()
	if m.jwks != nil && now.Sub(m.jwksAt) < cacheTTL {
		set := m.jwks
		m.mu.Unlock()
		return set, nil
	}
	// Not under the lock: Signer, called inside transactions, must never
	// wait for a lock held across a database query.
	m.mu.Unlock()

	rows, err := m.q.ListPublishedSigningKeys(ctx, ptr(now.Add(-m.retiredWindow())))
	if err != nil {
		return nil, fmt.Errorf("keys: list published keys: %w", err)
	}
	set := &jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, 0, len(rows))}
	for _, row := range rows {
		var jwk jose.JSONWebKey
		if err := json.Unmarshal(row.PublicJwk, &jwk); err != nil {
			return nil, fmt.Errorf("keys: stored JWK %s is invalid: %w", row.Kid, err)
		}
		if !jwk.IsPublic() {
			// Defence in depth: never serve private key material.
			return nil, fmt.Errorf("keys: stored JWK %s is not a public key", row.Kid)
		}
		set.Keys = append(set.Keys, jwk)
	}
	m.mu.Lock()
	m.jwks, m.jwksAt = set, now
	m.mu.Unlock()
	return set, nil
}

// Signer returns the active signing key.
//
// Tokens are signed inside database transactions, so Signer must not wait
// for a pool connection while its caller holds one: under load every
// connection would be held by a caller waiting here. A cached key is
// returned at once; once it is older than cacheTTL it is still used while
// one background reload runs, for up to 2*cacheTTL. Only a cold or very
// stale cache loads synchronously, and never while holding the lock.
func (m *Manager) Signer(ctx context.Context) (*SigningKey, error) {
	m.mu.Lock()
	signer, age := m.signer, m.opts.Now().Sub(m.signerAt)
	switch {
	case signer != nil && age < cacheTTL:
		m.mu.Unlock()
		return signer, nil
	case signer != nil && age < 2*cacheTTL:
		if !m.refreshing {
			m.refreshing = true
			go m.refreshSigner(context.WithoutCancel(ctx))
		}
		m.mu.Unlock()
		return signer, nil
	}
	m.mu.Unlock()
	return m.loadSigner(ctx)
}

func (m *Manager) refreshSigner(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, _ = m.loadSigner(ctx) // on failure the next call after 2*cacheTTL retries synchronously
	m.mu.Lock()
	m.refreshing = false
	m.mu.Unlock()
}

// loadSigner reads the active key from the database and caches it.
func (m *Manager) loadSigner(ctx context.Context) (*SigningKey, error) {
	now := m.opts.Now()
	row, err := m.q.GetSigningKeyByStatus(ctx, statusActive)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoActiveKey
	} else if err != nil {
		return nil, fmt.Errorf("keys: load active key: %w", err)
	}
	der, err := m.sealer.Open(ctx, row.PrivateKeyEncrypted, aad(row.Kid))
	if err != nil {
		return nil, fmt.Errorf("keys: decrypt signing key %s (is the master key correct?): %w", row.Kid, err)
	}
	defer clear(der)
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("keys: parse signing key %s: %w", row.Kid, err)
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("keys: signing key %s has unsupported type", row.Kid)
	}
	key := &SigningKey{KID: row.Kid, Alg: row.Alg, Signer: signer}
	m.mu.Lock()
	m.signer, m.signerAt = key, now
	m.mu.Unlock()
	return key, nil
}

// retiredWindow is how long a retired key stays published: the lifetime of
// the last token it could have signed (another node may keep signing with it
// for cacheTTL after rotation), plus clock skew.
func (m *Manager) retiredWindow() time.Duration {
	return m.opts.AccessTokenTTL + cacheTTL + clockSkew
}

// reload drops the caches after a key change and loads the new signer at
// once, outside any request's transaction, so token issuance never has to.
func (m *Manager) reload(ctx context.Context) {
	m.invalidate()
	_, _ = m.loadSigner(ctx)
}

func (m *Manager) invalidate() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.jwks, m.signer = nil, nil
}

func (m *Manager) inLockedTx(ctx context.Context, fn func(q *dbgen.Queries) error) error {
	tx, err := m.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("keys: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := m.q.WithTx(tx)
	if err := q.LockSigningKeys(ctx, advisoryLockID); err != nil {
		return fmt.Errorf("keys: acquire lock: %w", err)
	}
	if err := fn(q); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("keys: commit: %w", err)
	}
	return nil
}

// insertNew generates a key pair and stores it with the private half sealed.
func (m *Manager) insertNew(ctx context.Context, q *dbgen.Queries, status string, now time.Time) (string, error) {
	priv, pub, err := generate(m.opts.Alg)
	if err != nil {
		return "", err
	}
	jwk := jose.JSONWebKey{Key: pub, Algorithm: m.opts.Alg, Use: "sig"}
	thumb, err := jwk.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", fmt.Errorf("keys: thumbprint: %w", err)
	}
	jwk.KeyID = base64.RawURLEncoding.EncodeToString(thumb)
	publicJSON, err := jwk.MarshalJSON()
	if err != nil {
		return "", fmt.Errorf("keys: marshal public JWK: %w", err)
	}

	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", fmt.Errorf("keys: marshal private key: %w", err)
	}
	defer clear(der)
	sealed, err := m.sealer.Seal(ctx, der, aad(jwk.KeyID))
	if err != nil {
		return "", err
	}

	params := dbgen.InsertSigningKeyParams{
		Kid:                 jwk.KeyID,
		Alg:                 m.opts.Alg,
		PrivateKeyEncrypted: sealed,
		PublicJwk:           publicJSON,
		Status:              status,
		CreatedAt:           now,
	}
	if status == statusActive {
		params.ActivatedAt = &now
	}
	if err := q.InsertSigningKey(ctx, params); err != nil {
		return "", fmt.Errorf("keys: store %s key: %w", status, err)
	}
	return jwk.KeyID, nil
}

func generate(alg string) (priv crypto.Signer, pub crypto.PublicKey, err error) {
	switch alg {
	case AlgEdDSA:
		pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("keys: generate Ed25519 key: %w", err)
		}
		return privKey, pubKey, nil
	case AlgES256:
		privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("keys: generate P-256 key: %w", err)
		}
		return privKey, &privKey.PublicKey, nil
	default:
		return nil, nil, fmt.Errorf("keys: unsupported algorithm %q", alg)
	}
}

// aad binds a sealed private key to its row so ciphertexts cannot be swapped.
func aad(kid string) []byte { return []byte("signing_keys:" + kid) }

func ptr[T any](v T) *T { return &v }
