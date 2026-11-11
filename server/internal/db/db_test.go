package db_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/og-auth/og-auth/server/internal/db"
	"github.com/og-auth/og-auth/server/internal/testutil"
)

func newID(t *testing.T) uuid.UUID {
	t.Helper()
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func pgCode(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

func insertUser(ctx context.Context, pool *pgxpool.Pool, id uuid.UUID, email string) error {
	_, err := pool.Exec(ctx, `INSERT INTO users (id, project_id, email) VALUES ($1, '00000000-0000-0000-0000-000000000001', $2)`, id, email)
	return err
}

func TestOpenErrorsDoNotLeakURL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, url := range []string{
		"postgres://og:sup3rs3cret@127.0.0.1:1/og?sslmode=disable&connect_timeout=1",
		"postgres://og:sup3rs3cret@[bad/og",
	} {
		_, err := db.Open(ctx, url, 2)
		if err == nil {
			t.Fatalf("want error for %q", url)
		}
		if strings.Contains(err.Error(), "sup3rs3cret") {
			t.Errorf("error leaks credentials: %v", err)
		}
	}
}

func TestMigrations(t *testing.T) {
	pool := testutil.Postgres(t)
	ctx := context.Background()

	applied, err := db.Migrate(ctx, pool)
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if applied == 0 {
		t.Fatal("expected migrations to be applied")
	}

	t.Run("idempotent", func(t *testing.T) {
		again, err := db.Migrate(ctx, pool)
		if err != nil || again != 0 {
			t.Fatalf("second migrate: applied=%d err=%v", again, err)
		}
		cur, target, err := db.Version(ctx, pool)
		if err != nil || cur != target || cur != int64(applied) {
			t.Fatalf("version: cur=%d target=%d err=%v", cur, target, err)
		}
	})

	t.Run("core tables exist", func(t *testing.T) {
		for _, table := range []string{
			"users", "identities", "password_credentials", "mfa_factors", "sessions",
			"refresh_tokens", "verification_tokens", "apps", "oauth_providers",
			"api_keys", "signing_keys", "audit_events",
		} {
			var exists bool
			if err := pool.QueryRow(ctx, `SELECT to_regclass('public.' || $1) IS NOT NULL`, table).Scan(&exists); err != nil || !exists {
				t.Errorf("table %s missing (err=%v)", table, err)
			}
		}
	})

	t.Run("email unique among live users, case-insensitive", func(t *testing.T) {
		first := newID(t)
		if err := insertUser(ctx, pool, first, "Dana@Example.com"); err != nil {
			t.Fatal(err)
		}
		if err := insertUser(ctx, pool, newID(t), "dana@example.com"); pgCode(err) != "23505" {
			t.Fatalf("want unique violation, got %v", err)
		}
		// Soft-deleting frees the address for re-registration.
		if _, err := pool.Exec(ctx, `UPDATE users SET status = 'deleted', deleted_at = now() WHERE id = $1`, first); err != nil {
			t.Fatal(err)
		}
		if err := insertUser(ctx, pool, newID(t), "dana@example.com"); err != nil {
			t.Fatalf("email should be reusable after soft delete: %v", err)
		}
	})

	t.Run("deleted status and deleted_at stay consistent", func(t *testing.T) {
		id := newID(t)
		if err := insertUser(ctx, pool, id, "kofi@example.com"); err != nil {
			t.Fatal(err)
		}
		_, err := pool.Exec(ctx, `UPDATE users SET status = 'deleted' WHERE id = $1`, id)
		if pgCode(err) != "23514" {
			t.Fatalf("want check violation, got %v", err)
		}
	})

	t.Run("session revocation requires a known reason", func(t *testing.T) {
		userID, appID := newID(t), newID(t)
		if err := insertUser(ctx, pool, userID, "ama@example.com"); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO apps (id, project_id, name, type) VALUES ($1, '00000000-0000-0000-0000-000000000001', 'web', 'web')`, appID); err != nil {
			t.Fatal(err)
		}
		sid := newID(t)
		if _, err := pool.Exec(ctx, `INSERT INTO sessions (id, project_id, user_id, app_id, expires_at, idle_expires_at)
			VALUES ($1, '00000000-0000-0000-0000-000000000001', $2, $3, now() + interval '90 days', now() + interval '14 days')`, sid, userID, appID); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE sessions SET revoked_at = now() WHERE id = $1`, sid); pgCode(err) != "23514" {
			t.Fatalf("revoked_at without reason: want check violation, got %v", err)
		}
		if _, err := pool.Exec(ctx, `UPDATE sessions SET revoked_at = now(), revoked_reason = 'because' WHERE id = $1`, sid); pgCode(err) != "23514" {
			t.Fatalf("unknown reason: want check violation, got %v", err)
		}
		if _, err := pool.Exec(ctx, `UPDATE sessions SET revoked_at = now(), revoked_reason = 'token_reuse' WHERE id = $1`, sid); err != nil {
			t.Fatalf("valid revocation: %v", err)
		}
		// Deleting the user cascades to sessions.
		if _, err := pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE id = $1`, sid).Scan(&n); err != nil || n != 0 {
			t.Fatalf("sessions not cascaded: n=%d err=%v", n, err)
		}
	})

	t.Run("only one active signing key", func(t *testing.T) {
		ins := `INSERT INTO signing_keys (kid, alg, private_key_encrypted, public_jwk, status) VALUES ($1, 'EdDSA', '\x00', '{}', 'active')`
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err := tx.Exec(ctx, ins, "k1"); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, ins, "k2"); pgCode(err) != "23505" {
			t.Fatalf("want unique violation, got %v", err)
		}
	})

	t.Run("audit events are partitioned and append-only", func(t *testing.T) {
		id := newID(t)
		if _, err := pool.Exec(ctx, `INSERT INTO audit_events (id, actor_type, action, result) VALUES ($1, 'system', 'test.run', 'success')`, id); err != nil {
			t.Fatal(err)
		}
		var partition string
		if err := pool.QueryRow(ctx, `SELECT tableoid::regclass::text FROM audit_events WHERE id = $1`, id).Scan(&partition); err != nil {
			t.Fatal(err)
		}
		if want := "audit_events_" + time.Now().UTC().Format("2006_01"); partition != want {
			t.Errorf("row landed in %s, want %s", partition, want)
		}
		// Far-future rows fall back to the default partition rather than failing.
		if _, err := pool.Exec(ctx, `INSERT INTO audit_events (id, occurred_at, actor_type, action, result)
			VALUES ($1, now() + interval '5 years', 'system', 'test.future', 'success')`, newID(t)); err != nil {
			t.Fatalf("default partition insert: %v", err)
		}
		if _, err := pool.Exec(ctx, `UPDATE audit_events SET action = 'tampered' WHERE id = $1`, id); pgCode(err) != "42501" {
			t.Fatalf("update: want append-only rejection, got %v", err)
		}
		if _, err := pool.Exec(ctx, `DELETE FROM audit_events WHERE id = $1`, id); pgCode(err) != "42501" {
			t.Fatalf("delete: want append-only rejection, got %v", err)
		}
	})

	t.Run("down migrations unwind cleanly", func(t *testing.T) {
		for range applied {
			if err := db.MigrateDown(ctx, pool); err != nil {
				t.Fatalf("down: %v", err)
			}
		}
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tablename <> 'goose_db_version'`).Scan(&n); err != nil || n != 0 {
			t.Fatalf("tables left after full rollback: n=%d err=%v", n, err)
		}
		if _, err := db.Migrate(ctx, pool); err != nil {
			t.Fatalf("re-migrate: %v", err)
		}
	})
}
