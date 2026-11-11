// Package keys manages the JWT signing keys: generation, storage encrypted
// at rest, rotation with overlap (SEC-11), and the public JWKS.
//
// Lifecycle: next -> active -> retired. The successor ("next") is published
// in the JWKS before it ever signs, so resource servers have it cached by the
// time it activates; a retired key stays published until every token it
// signed has expired.
//
// Keys come in rings (GAP-022). The shared ring (uuid.Nil) signs for every
// project that uses the deployment's issuer; a project with its own issuer
// has a ring of its own, rotated and published separately.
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
	"github.com/google/uuid"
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

	mu          sync.Mutex
	published   []publishedKey
	publishedAt time.Time
	signers     map[uuid.UUID]*signerEntry
}

// publishedKey is a public key of some ring.
type publishedKey struct {
	jwk  jose.JSONWebKey
	ring uuid.UUID
}

type signerEntry struct {
	key *SigningKey
	at  time.Time
	// refreshing is set while a background reload runs.
	refreshing bool
}

// Shared is the shared ring.
var Shared = uuid.Nil

func ringArg(ring uuid.UUID) *uuid.UUID {
	if ring == uuid.Nil {
		return nil
	}
	return &ring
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
	return &Manager{pool: pool, q: dbgen.New(pool), sealer: sealer, opts: opts, signers: map[uuid.UUID]*signerEntry{}}, nil
}

// Bootstrap ensures the shared ring has an active key and a successor.
func (m *Manager) Bootstrap(ctx context.Context) error { return m.BootstrapRing(ctx, Shared) }

// BootstrapRing ensures ring has an active key and a successor. It is
// idempotent and safe to call concurrently from several nodes.
func (m *Manager) BootstrapRing(ctx context.Context, ring uuid.UUID) error {
	err := m.inLockedTx(ctx, func(q *dbgen.Queries) error {
		now := m.opts.Now()
		for _, status := range []string{statusActive, statusNext} {
			_, err := q.GetSigningKeyByStatus(ctx, dbgen.GetSigningKeyByStatusParams{Status: status, Ring: ringArg(ring)})
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				if _, err := m.insertNew(ctx, q, ring, status, now); err != nil {
					return err
				}
			case err != nil:
				return fmt.Errorf("keys: load %s key: %w", status, err)
			}
		}
		return nil
	})
	m.reload(ctx, ring)
	return err
}

// Rotate rotates the shared ring.
func (m *Manager) Rotate(ctx context.Context) (string, error) { return m.RotateRing(ctx, Shared) }

// RotateRing retires ring's active key, activates its successor and
// generates a new successor. It returns the kid of the newly active key.
func (m *Manager) RotateRing(ctx context.Context, ring uuid.UUID) (string, error) {
	var activeKID string
	err := m.inLockedTx(ctx, func(q *dbgen.Queries) (err error) {
		activeKID, err = m.rotateLocked(ctx, q, ring)
		return err
	})
	m.reload(ctx, ring)
	return activeKID, err
}

func (m *Manager) rotateLocked(ctx context.Context, q *dbgen.Queries, ring uuid.UUID) (string, error) {
	now := m.opts.Now()
	// Retire first: at most one key per ring may be active at any instant.
	if _, err := q.RetireActiveSigningKey(ctx, dbgen.RetireActiveSigningKeyParams{RetiredAt: &now, Ring: ringArg(ring)}); err != nil {
		return "", fmt.Errorf("keys: retire active key: %w", err)
	}
	kid, err := q.ActivateNextSigningKey(ctx, dbgen.ActivateNextSigningKeyParams{ActivatedAt: &now, Ring: ringArg(ring)})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// No successor was staged (never bootstrapped): activate a fresh key.
		if kid, err = m.insertNew(ctx, q, ring, statusActive, now); err != nil {
			return "", err
		}
	case err != nil:
		return "", fmt.Errorf("keys: activate next key: %w", err)
	}
	_, err = m.insertNew(ctx, q, ring, statusNext, now)
	return kid, err
}

// RotateIfDue rotates every ring whose active key has been signing for at
// least interval (SEC-11). It reports whether any rotation happened. Safe
// to call from several nodes: only one of them rotates a ring.
func (m *Manager) RotateIfDue(ctx context.Context, interval time.Duration) (bool, error) {
	rings, err := m.q.ListActiveKeyRings(ctx)
	if err != nil {
		return false, fmt.Errorf("keys: list rings: %w", err)
	}
	if len(rings) == 0 {
		return false, ErrNoActiveKey
	}
	anyRotated := false
	var errs []error
	for _, r := range rings {
		ring := Shared
		if r != nil {
			ring = *r
		}
		rotated, err := m.rotateRingIfDue(ctx, ring, interval)
		anyRotated = anyRotated || rotated
		if err != nil {
			errs = append(errs, err)
		}
	}
	return anyRotated, errors.Join(errs...)
}

func (m *Manager) rotateRingIfDue(ctx context.Context, ring uuid.UUID, interval time.Duration) (bool, error) {
	row, err := m.q.GetSigningKeyByStatus(ctx, dbgen.GetSigningKeyByStatusParams{Status: statusActive, Ring: ringArg(ring)})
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
		current, err := q.GetSigningKeyByStatus(ctx, dbgen.GetSigningKeyByStatusParams{Status: statusActive, Ring: ringArg(ring)})
		if err != nil {
			return fmt.Errorf("keys: load active key: %w", err)
		}
		if current.Kid != row.Kid {
			return nil
		}
		rotated = true
		_, err = m.rotateLocked(ctx, q, ring)
		return err
	})
	m.reload(ctx, ring)
	return rotated, err
}

// KeyInfo describes a signing key, without key material.
type KeyInfo = dbgen.ListSigningKeysRow

// List returns every key of the shared ring and its lifecycle state.
func (m *Manager) List(ctx context.Context) ([]KeyInfo, error) { return m.ListRing(ctx, Shared) }

// ListRing returns every key of ring.
func (m *Manager) ListRing(ctx context.Context, ring uuid.UUID) ([]KeyInfo, error) {
	keys, err := m.q.ListSigningKeys(ctx, ringArg(ring))
	if err != nil {
		return nil, fmt.Errorf("keys: list: %w", err)
	}
	return keys, nil
}

// ErrUnknownKey is returned when revoking a key that does not exist.
var ErrUnknownKey = errors.New("keys: no such key")

// RingOf returns the ring a key belongs to.
func (m *Manager) RingOf(ctx context.Context, kid string) (uuid.UUID, error) {
	r, err := m.q.GetSigningKeyRing(ctx, kid)
	if errors.Is(err, pgx.ErrNoRows) {
		return Shared, ErrUnknownKey
	} else if err != nil {
		return Shared, fmt.Errorf("keys: load key: %w", err)
	}
	if r == nil {
		return Shared, nil
	}
	return *r, nil
}

// Revoke withdraws a compromised key (REV-8): it leaves the JWKS at once,
// so every token it signed stops verifying. If it is its ring's active
// key, a rotation happens first so signing continues with a fresh key.
func (m *Manager) Revoke(ctx context.Context, kid string) error {
	ring, err := m.RingOf(ctx, kid)
	if err != nil {
		return err
	}
	err = m.inLockedTx(ctx, func(q *dbgen.Queries) error {
		active, err := q.GetSigningKeyByStatus(ctx, dbgen.GetSigningKeyByStatusParams{Status: statusActive, Ring: ringArg(ring)})
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("keys: load active key: %w", err)
		}
		if err == nil && active.Kid == kid {
			if _, err := m.rotateLocked(ctx, q, ring); err != nil {
				return err
			}
		}
		next, err := q.GetSigningKeyByStatus(ctx, dbgen.GetSigningKeyByStatusParams{Status: statusNext, Ring: ringArg(ring)})
		if err == nil && next.Kid == kid {
			// Revoking the successor: stage a replacement.
			defer func() { _, _ = m.insertNew(ctx, q, ring, statusNext, m.opts.Now()) }()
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
	m.reload(ctx, ring)
	return err
}

// RevokedSince lists keys of any ring revoked at or after since.
func (m *Manager) RevokedSince(ctx context.Context, since time.Time) ([]dbgen.ListRevokedKeysSinceRow, error) {
	rows, err := m.q.ListRevokedKeysSince(ctx, &since)
	if err != nil {
		return nil, fmt.Errorf("keys: list revoked: %w", err)
	}
	return rows, nil
}

// allPublished returns every ring's published keys, cached for cacheTTL.
func (m *Manager) allPublished(ctx context.Context) ([]publishedKey, error) {
	m.mu.Lock()
	now := m.opts.Now()
	if m.published != nil && now.Sub(m.publishedAt) < cacheTTL {
		keys := m.published
		m.mu.Unlock()
		return keys, nil
	}
	// Not under the lock: Signer, called inside transactions, must never
	// wait for a lock held across a database query.
	m.mu.Unlock()

	rows, err := m.q.ListPublishedSigningKeys(ctx, ptr(now.Add(-m.retiredWindow())))
	if err != nil {
		return nil, fmt.Errorf("keys: list published keys: %w", err)
	}
	keys := make([]publishedKey, 0, len(rows))
	for _, row := range rows {
		var jwk jose.JSONWebKey
		if err := json.Unmarshal(row.PublicJwk, &jwk); err != nil {
			return nil, fmt.Errorf("keys: stored JWK %s is invalid: %w", row.Kid, err)
		}
		if !jwk.IsPublic() {
			// Defence in depth: never serve private key material.
			return nil, fmt.Errorf("keys: stored JWK %s is not a public key", row.Kid)
		}
		pk := publishedKey{jwk: jwk}
		if row.ProjectID != nil {
			pk.ring = *row.ProjectID
		}
		keys = append(keys, pk)
	}
	m.mu.Lock()
	m.published, m.publishedAt = keys, now
	m.mu.Unlock()
	return keys, nil
}

// JWKS returns the shared ring's public keys.
func (m *Manager) JWKS(ctx context.Context) (*jose.JSONWebKeySet, error) {
	return m.JWKSFor(ctx, Shared)
}

// JWKSFor returns the public keys resource servers need to verify tokens
// of ring's issuer.
func (m *Manager) JWKSFor(ctx context.Context, ring uuid.UUID) (*jose.JSONWebKeySet, error) {
	all, err := m.allPublished(ctx)
	if err != nil {
		return nil, err
	}
	set := &jose.JSONWebKeySet{Keys: []jose.JSONWebKey{}}
	for _, k := range all {
		if k.ring == ring {
			set.Keys = append(set.Keys, k.jwk)
		}
	}
	return set, nil
}

// Lookup finds a published key of any ring by its kid.
func (m *Manager) Lookup(ctx context.Context, kid string) (jose.JSONWebKey, uuid.UUID, bool, error) {
	all, err := m.allPublished(ctx)
	if err != nil {
		return jose.JSONWebKey{}, Shared, false, err
	}
	for _, k := range all {
		if k.jwk.KeyID == kid {
			return k.jwk, k.ring, true, nil
		}
	}
	return jose.JSONWebKey{}, Shared, false, nil
}

// Signer returns the shared ring's active signing key.
func (m *Manager) Signer(ctx context.Context) (*SigningKey, error) { return m.SignerFor(ctx, Shared) }

// SignerFor returns ring's active signing key.
//
// Tokens are signed inside database transactions, so SignerFor must not
// wait for a pool connection while its caller holds one: under load every
// connection would be held by a caller waiting here. A cached key is
// returned at once; once it is older than cacheTTL it is still used while
// one background reload runs, for up to 2*cacheTTL. Only a cold or very
// stale cache loads synchronously, and never while holding the lock.
func (m *Manager) SignerFor(ctx context.Context, ring uuid.UUID) (*SigningKey, error) {
	m.mu.Lock()
	e := m.signers[ring]
	if e != nil && e.key != nil {
		age := m.opts.Now().Sub(e.at)
		switch {
		case age < cacheTTL:
			m.mu.Unlock()
			return e.key, nil
		case age < 2*cacheTTL:
			if !e.refreshing {
				e.refreshing = true
				go m.refreshSigner(context.WithoutCancel(ctx), ring)
			}
			m.mu.Unlock()
			return e.key, nil
		}
	}
	m.mu.Unlock()
	return m.loadSigner(ctx, ring)
}

func (m *Manager) refreshSigner(ctx context.Context, ring uuid.UUID) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, _ = m.loadSigner(ctx, ring) // on failure the next call after 2*cacheTTL retries synchronously
	m.mu.Lock()
	if e := m.signers[ring]; e != nil {
		e.refreshing = false
	}
	m.mu.Unlock()
}

// loadSigner reads ring's active key from the database and caches it.
func (m *Manager) loadSigner(ctx context.Context, ring uuid.UUID) (*SigningKey, error) {
	now := m.opts.Now()
	row, err := m.q.GetSigningKeyByStatus(ctx, dbgen.GetSigningKeyByStatusParams{Status: statusActive, Ring: ringArg(ring)})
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
	e := m.signers[ring]
	if e == nil {
		e = &signerEntry{}
		m.signers[ring] = e
	}
	e.key, e.at = key, now
	m.mu.Unlock()
	return key, nil
}

// retiredWindow is how long a retired key stays published: the lifetime of
// the last token it could have signed (another node may keep signing with it
// for cacheTTL after rotation), plus clock skew.
func (m *Manager) retiredWindow() time.Duration {
	return m.opts.AccessTokenTTL + cacheTTL + clockSkew
}

// reload drops the caches after a key change and loads ring's new signer
// at once, outside any request's transaction, so token issuance never has
// to.
func (m *Manager) reload(ctx context.Context, ring uuid.UUID) {
	m.mu.Lock()
	m.published = nil
	delete(m.signers, ring)
	m.mu.Unlock()
	_, _ = m.loadSigner(ctx, ring)
}

// invalidate drops every cache.
func (m *Manager) invalidate() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.published = nil
	clear(m.signers)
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

// insertNew generates a key pair for ring and stores it with the private
// half sealed.
func (m *Manager) insertNew(ctx context.Context, q *dbgen.Queries, ring uuid.UUID, status string, now time.Time) (string, error) {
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
		Ring:                ringArg(ring),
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
