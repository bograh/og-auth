package keys

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/og-auth/og-auth/server/internal/envelope"
	"github.com/og-auth/og-auth/server/internal/testutil"
)

const accessTTL = 10 * time.Minute

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Advance(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.t = c.t.Add(d) }

func newSealer(t *testing.T) *envelope.Sealer {
	t.Helper()
	key := make([]byte, envelope.KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	kp, err := envelope.NewLocalKeyProvider(key)
	if err != nil {
		t.Fatal(err)
	}
	return envelope.New(kp)
}

func newManager(t *testing.T, pool *pgxpool.Pool, sealer *envelope.Sealer, alg string, c *clock) *Manager {
	t.Helper()
	m, err := NewManager(pool, sealer, Options{Alg: alg, AccessTokenTTL: accessTTL, Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func statusCounts(t *testing.T, pool *pgxpool.Pool) map[string]int {
	t.Helper()
	rows, err := pool.Query(context.Background(), `SELECT status, count(*) FROM signing_keys GROUP BY status`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var s string
		var n int
		if err := rows.Scan(&s, &n); err != nil {
			t.Fatal(err)
		}
		out[s] = n
	}
	return out
}

func reset(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), `TRUNCATE signing_keys`); err != nil {
		t.Fatal(err)
	}
}

func kids(set *jose.JSONWebKeySet) []string {
	out := make([]string, len(set.Keys))
	for i, k := range set.Keys {
		out[i] = k.KeyID
	}
	return out
}

func TestManager(t *testing.T) {
	pool := testutil.MigratedPostgres(t)
	ctx := context.Background()
	sealer := newSealer(t)

	t.Run("signer before bootstrap", func(t *testing.T) {
		m := newManager(t, pool, sealer, AlgEdDSA, &clock{t: time.Now()})
		if _, err := m.Signer(ctx); !errors.Is(err, ErrNoActiveKey) {
			t.Fatalf("want ErrNoActiveKey, got %v", err)
		}
	})

	t.Run("bootstrap is idempotent", func(t *testing.T) {
		reset(t, pool)
		m := newManager(t, pool, sealer, AlgEdDSA, &clock{t: time.Now()})
		for range 3 {
			if err := m.Bootstrap(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if got := statusCounts(t, pool); got["active"] != 1 || got["next"] != 1 || len(got) != 2 {
			t.Fatalf("status counts = %v", got)
		}
	})

	t.Run("concurrent bootstrap from many nodes", func(t *testing.T) {
		reset(t, pool)
		var wg sync.WaitGroup
		errs := make(chan error, 12)
		for range 12 {
			wg.Go(func() {
				m := newManager(t, pool, sealer, AlgEdDSA, &clock{t: time.Now()})
				errs <- m.Bootstrap(ctx)
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("bootstrap: %v", err)
			}
		}
		if got := statusCounts(t, pool); got["active"] != 1 || got["next"] != 1 || len(got) != 2 {
			t.Fatalf("status counts = %v", got)
		}
	})

	for _, alg := range []string{AlgEdDSA, AlgES256} {
		t.Run("sign and verify via JWKS/"+alg, func(t *testing.T) {
			reset(t, pool)
			m := newManager(t, pool, sealer, alg, &clock{t: time.Now()})
			if err := m.Bootstrap(ctx); err != nil {
				t.Fatal(err)
			}
			key, err := m.Signer(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if key.Alg != alg {
				t.Fatalf("alg = %s", key.Alg)
			}
			signer, err := jose.NewSigner(
				jose.SigningKey{Algorithm: jose.SignatureAlgorithm(key.Alg), Key: jose.JSONWebKey{Key: key.Signer, KeyID: key.KID}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			jws, err := signer.Sign([]byte(`{"sub":"u1"}`))
			if err != nil {
				t.Fatal(err)
			}
			compact, _ := jws.CompactSerialize()

			set, err := m.JWKS(ctx)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := jose.ParseSignedCompact(compact, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(alg)})
			if err != nil {
				t.Fatal(err)
			}
			match := set.Key(parsed.Signatures[0].Header.KeyID)
			if len(match) != 1 {
				t.Fatalf("kid %s not found exactly once in JWKS %v", key.KID, kids(set))
			}
			if _, err := parsed.Verify(match[0]); err != nil {
				t.Fatalf("verify: %v", err)
			}
			if match[0].Use != "sig" || match[0].Algorithm != alg {
				t.Errorf("JWK metadata: use=%q alg=%q", match[0].Use, match[0].Algorithm)
			}
		})
	}

	t.Run("JWKS never contains private material", func(t *testing.T) {
		reset(t, pool)
		for _, alg := range []string{AlgEdDSA, AlgES256} {
			m := newManager(t, pool, sealer, alg, &clock{t: time.Now()})
			if _, err := m.Rotate(ctx); err != nil {
				t.Fatal(err)
			}
			set, err := m.JWKS(ctx)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(set)
			var doc struct {
				Keys []map[string]any `json:"keys"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			for _, k := range doc.Keys {
				for _, private := range []string{"d", "p", "q", "dp", "dq", "qi", "k"} {
					if _, ok := k[private]; ok {
						t.Fatalf("JWKS exposes private parameter %q", private)
					}
				}
			}
		}
	})

	t.Run("private keys are encrypted at rest", func(t *testing.T) {
		reset(t, pool)
		m := newManager(t, pool, sealer, AlgEdDSA, &clock{t: time.Now()})
		if err := m.Bootstrap(ctx); err != nil {
			t.Fatal(err)
		}
		key, err := m.Signer(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var stored []byte
		if err := pool.QueryRow(ctx, `SELECT private_key_encrypted FROM signing_keys WHERE kid = $1`, key.KID).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		// PKCS#8 Ed25519 keys start with this ASN.1 prefix; the seed follows it.
		if bytes.Contains(stored, []byte{0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70}) {
			t.Fatal("private key stored in plaintext")
		}

		// A node with a different master key must fail loudly, not sign.
		other := newManager(t, pool, newSealer(t), AlgEdDSA, &clock{t: time.Now()})
		if _, err := other.Signer(ctx); err == nil || !strings.Contains(err.Error(), "master key") {
			t.Fatalf("want master-key error, got %v", err)
		}

		// Moving a sealed key onto another row must not decrypt (AAD binding).
		if _, err := pool.Exec(ctx, `UPDATE signing_keys SET private_key_encrypted =
			(SELECT private_key_encrypted FROM signing_keys WHERE status = 'next') WHERE status = 'active'`); err != nil {
			t.Fatal(err)
		}
		fresh := newManager(t, pool, sealer, AlgEdDSA, &clock{t: time.Now()})
		if _, err := fresh.Signer(ctx); err == nil {
			t.Fatal("swapped ciphertext decrypted")
		}
	})

	t.Run("rotation overlaps keys", func(t *testing.T) {
		reset(t, pool)
		c := &clock{t: time.Now()}
		m := newManager(t, pool, sealer, AlgEdDSA, c)
		if err := m.Bootstrap(ctx); err != nil {
			t.Fatal(err)
		}
		before, _ := m.Signer(ctx)
		setBefore, _ := m.JWKS(ctx)
		if len(setBefore.Keys) != 2 {
			t.Fatalf("want active+next published, got %v", kids(setBefore))
		}
		var nextKID string
		for _, k := range setBefore.Keys {
			if k.KeyID != before.KID {
				nextKID = k.KeyID
			}
		}

		newKID, err := m.Rotate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if newKID != nextKID {
			t.Fatalf("rotation activated %s, want pre-published successor %s", newKID, nextKID)
		}
		after, _ := m.Signer(ctx)
		if after.KID != newKID {
			t.Fatalf("signer kid = %s, want %s", after.KID, newKID)
		}
		if got := statusCounts(t, pool); got["active"] != 1 || got["next"] != 1 || got["retired"] != 1 {
			t.Fatalf("status counts = %v", got)
		}

		// The retired key stays published while its tokens can still be live...
		set, _ := m.JWKS(ctx)
		if len(set.Keys) != 3 || len(set.Key(before.KID)) != 1 {
			t.Fatalf("retired key must stay in JWKS, got %v", kids(set))
		}
		c.Advance(accessTTL)
		if set, _ = m.JWKS(ctx); len(set.Key(before.KID)) != 1 {
			t.Fatal("retired key dropped before its tokens expired")
		}
		// ...and is dropped once they cannot be.
		c.Advance(cacheTTL + clockSkew + time.Second)
		if set, _ = m.JWKS(ctx); len(set.Keys) != 2 || len(set.Key(before.KID)) != 0 {
			t.Fatalf("retired key still published after window: %v", kids(set))
		}
	})

	t.Run("scheduled rotation only when due, once across nodes", func(t *testing.T) {
		reset(t, pool)
		c := &clock{t: time.Now()}
		m := newManager(t, pool, sealer, AlgEdDSA, c)
		if err := m.Bootstrap(ctx); err != nil {
			t.Fatal(err)
		}
		const interval = 90 * 24 * time.Hour
		if rotated, err := m.RotateIfDue(ctx, interval); rotated || err != nil {
			t.Fatalf("fresh key rotated: %v %v", rotated, err)
		}
		c.Advance(interval + time.Hour)

		// Several nodes notice at the same moment; exactly one rotates.
		var wg sync.WaitGroup
		results := make(chan bool, 8)
		for range 8 {
			wg.Go(func() {
				node := newManager(t, pool, sealer, AlgEdDSA, c)
				rotated, err := node.RotateIfDue(ctx, interval)
				if err != nil {
					t.Errorf("RotateIfDue: %v", err)
				}
				results <- rotated
			})
		}
		wg.Wait()
		close(results)
		n := 0
		for r := range results {
			if r {
				n++
			}
		}
		if got := statusCounts(t, pool); n != 1 || got["retired"] != 1 || got["active"] != 1 || got["next"] != 1 {
			t.Fatalf("rotations=%d status=%v, want exactly one rotation", n, got)
		}
	})

	t.Run("rotate without bootstrap still yields a usable key", func(t *testing.T) {
		reset(t, pool)
		m := newManager(t, pool, sealer, AlgEdDSA, &clock{t: time.Now()})
		kid, err := m.Rotate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		key, err := m.Signer(ctx)
		if err != nil || key.KID != kid {
			t.Fatalf("signer: %v", err)
		}
	})

	t.Run("revoked keys are never published", func(t *testing.T) {
		reset(t, pool)
		m := newManager(t, pool, sealer, AlgEdDSA, &clock{t: time.Now()})
		if err := m.Bootstrap(ctx); err != nil {
			t.Fatal(err)
		}
		old, _ := m.Signer(ctx)
		if _, err := m.Rotate(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE signing_keys SET status = 'revoked', revoked_at = now() WHERE kid = $1`, old.KID); err != nil {
			t.Fatal(err)
		}
		m.invalidate()
		set, _ := m.JWKS(ctx)
		if len(set.Key(old.KID)) != 0 {
			t.Fatal("revoked key published in JWKS")
		}
	})
}

func TestNewManagerValidation(t *testing.T) {
	if _, err := NewManager(nil, nil, Options{Alg: "HS256", AccessTokenTTL: time.Minute}); err == nil {
		t.Error("HS256 accepted")
	}
	if _, err := NewManager(nil, nil, Options{}); err == nil {
		t.Error("zero AccessTokenTTL accepted")
	}
}

func TestRings(t *testing.T) {
	pool := testutil.MigratedPostgres(t)
	ctx := context.Background()
	reset(t, pool)
	project := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO projects (id, slug, name) VALUES ($1, 'ring', 'Ring')`, project); err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Now()}
	m := newManager(t, pool, newSealer(t), AlgEdDSA, c)
	if err := m.Bootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SignerFor(ctx, project); !errors.Is(err, ErrNoActiveKey) {
		t.Fatalf("project ring before bootstrap: %v", err)
	}
	if err := m.BootstrapRing(ctx, project); err != nil {
		t.Fatal(err)
	}
	shared, _ := m.Signer(ctx)
	own, err := m.SignerFor(ctx, project)
	if err != nil || own.KID == shared.KID {
		t.Fatalf("project signer: %v %v", own, err)
	}
	// Each ring publishes only its own keys, and Lookup knows the ring.
	sharedSet, _ := m.JWKS(ctx)
	ownSet, _ := m.JWKSFor(ctx, project)
	if len(sharedSet.Key(own.KID)) != 0 || len(ownSet.Key(own.KID)) != 1 || len(ownSet.Keys) != 2 {
		t.Fatalf("published sets: shared %d own %d", len(sharedSet.Keys), len(ownSet.Keys))
	}
	if _, ring, ok, _ := m.Lookup(ctx, own.KID); !ok || ring != project {
		t.Fatalf("lookup: %v %v", ring, ok)
	}
	// Rotating one ring leaves the other alone; RotateIfDue covers both.
	if _, err := m.RotateRing(ctx, project); err != nil {
		t.Fatal(err)
	}
	if s, _ := m.Signer(ctx); s.KID != shared.KID {
		t.Fatal("rotating the project ring rotated the shared one")
	}
	c.Advance(100 * 24 * time.Hour)
	if rotated, err := m.RotateIfDue(ctx, 90*24*time.Hour); err != nil || !rotated {
		t.Fatalf("rotate if due: %v %v", rotated, err)
	}
	if s, _ := m.Signer(ctx); s.KID == shared.KID {
		t.Fatal("shared ring not rotated")
	}
	// Revoking a project key replaces it within its ring.
	cur, _ := m.SignerFor(ctx, project)
	if err := m.Revoke(ctx, cur.KID); err != nil {
		t.Fatal(err)
	}
	if next, _ := m.SignerFor(ctx, project); next.KID == cur.KID {
		t.Fatal("revoked key still signing")
	}
}
