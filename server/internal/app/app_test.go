package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/og-auth/og-auth/server/internal/app"
	"github.com/og-auth/og-auth/server/internal/config"
	"github.com/og-auth/og-auth/server/internal/logging"
	"github.com/og-auth/og-auth/server/internal/testutil"
)

const masterKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="

func testConfig(pgURL, redisURL string) *config.Config {
	cfg := config.Default()
	cfg.Env = config.EnvDevelopment
	cfg.MasterKey = config.Secret(masterKey)
	cfg.Server.PublicURL = "http://localhost:8080"
	cfg.Server.Addr = "127.0.0.1:0"
	cfg.Database.URL = config.Secret(pgURL)
	cfg.Redis.URL = config.Secret(redisURL)
	cfg.Server.MetricsAddr = "" // parallel test servers must not fight over :9090
	return &cfg
}

func getJSON(t *testing.T, url string, into any) int {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer func() { _ = res.Body.Close() }()
	if into != nil {
		if err := json.NewDecoder(res.Body).Decode(into); err != nil {
			t.Fatalf("decode %s: %v", url, err)
		}
	}
	return res.StatusCode
}

// Boots the whole server against real PostgreSQL and Redis, as
// `og-auth serve` does on a fresh install.
func TestServerEndToEnd(t *testing.T) {
	pgURL, redisURL := testutil.PostgresURL(t), testutil.RedisURL(t)
	cfg := testConfig(pgURL, redisURL)
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logger := logging.New(&logs, "debug", "json")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	a, err := app.New(ctx, cfg, logger, app.Options{})
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	defer a.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + ln.Addr().String()
	served := make(chan error, 1)
	go func() { served <- a.ServeListener(ctx, ln) }()

	var health struct{ Status string }
	if code := getJSON(t, base+"/healthz", &health); code != 200 || health.Status != "ok" {
		t.Fatalf("healthz: %d %+v", code, health)
	}

	var ready struct {
		Status string
		Checks struct{ Postgres, Redis string }
	}
	if code := getJSON(t, base+"/readyz", &ready); code != 200 || ready.Checks.Postgres != "ok" || ready.Checks.Redis != "ok" {
		t.Fatalf("readyz: %d %+v", code, ready)
	}

	// First boot migrated the schema and generated an active key plus its successor.
	var jwks struct {
		Keys []struct{ Kid, Kty, Alg, Use, Crv string }
	}
	if code := getJSON(t, base+"/.well-known/jwks.json", &jwks); code != 200 {
		t.Fatalf("jwks: %d", code)
	}
	if len(jwks.Keys) != 2 {
		t.Fatalf("want active + next key, got %d", len(jwks.Keys))
	}
	for _, k := range jwks.Keys {
		if k.Kty != "OKP" || k.Alg != "EdDSA" || k.Use != "sig" || k.Crv != "Ed25519" || k.Kid == "" {
			t.Errorf("unexpected key %+v", k)
		}
	}

	// A second node starting against the same database reuses the same keys.
	b, err := app.New(ctx, cfg, logger, app.Options{})
	if err != nil {
		t.Fatalf("second app.New: %v", err)
	}
	set, err := b.Keys().JWKS(ctx)
	b.Close()
	if err != nil || len(set.Keys) != 2 || len(set.Key(jwks.Keys[0].Kid)) != 1 {
		t.Fatalf("second node sees different keys (err=%v)", err)
	}

	// Rotation is visible through the API once the JWKS cache is refreshed.
	if _, err := a.Keys().Rotate(ctx); err != nil {
		t.Fatal(err)
	}
	if code := getJSON(t, base+"/v1/.well-known/jwks.json", &jwks); code != 200 || len(jwks.Keys) != 3 {
		t.Fatalf("after rotation want 3 published keys, got %d (status %d)", len(jwks.Keys), code)
	}

	// Graceful shutdown.
	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("serve returned: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server did not shut down")
	}

	// Nothing sensitive in the startup/request logs.
	for _, secret := range []string{masterKey, "ogauth:ogauth@"} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("logs leak %q", secret)
		}
	}
}

func TestReadyzReportsRedisOutage(t *testing.T) {
	pgURL := testutil.PostgresURL(t)
	// Nothing listens on this port.
	cfg := testConfig(pgURL, "redis://127.0.0.1:1/0")
	ctx := context.Background()
	a, err := app.New(ctx, cfg, logging.New(&bytes.Buffer{}, "error", "json"), app.Options{})
	if err != nil {
		t.Fatalf("app.New must not require Redis to boot: %v", err)
	}
	defer a.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { _ = a.ServeListener(ctx, ln) }()
	base := "http://" + ln.Addr().String()

	var ready struct {
		Status string
		Checks struct{ Postgres, Redis string }
	}
	if code := getJSON(t, base+"/readyz", &ready); code != 503 || ready.Checks.Postgres != "ok" || ready.Checks.Redis != "fail" {
		t.Fatalf("readyz: %d %+v", code, ready)
	}
	// Liveness and JWKS keep working without Redis (PRD §9.3.3).
	if code := getJSON(t, base+"/healthz", nil); code != 200 {
		t.Fatalf("healthz: %d", code)
	}
	if code := getJSON(t, base+"/.well-known/jwks.json", nil); code != 200 {
		t.Fatalf("jwks: %d", code)
	}
}

func TestNewErrorsDoNotLeakSecrets(t *testing.T) {
	cfg := testConfig("postgres://og:pgpassw0rd@127.0.0.1:1/og?connect_timeout=1", "redis://:redispassw0rd@127.0.0.1:1/0")
	_, err := app.New(context.Background(), cfg, logging.New(&bytes.Buffer{}, "error", "json"), app.Options{})
	if err == nil {
		t.Fatal("want error")
	}
	for _, s := range []string{"pgpassw0rd", "redispassw0rd", masterKey} {
		if strings.Contains(err.Error(), s) {
			t.Errorf("error leaks %q: %v", s, err)
		}
	}
}

// `og-auth migrate` builds the app before any table exists: nothing at
// construction may read the schema (the Helm migration job found this).
func TestNewBeforeMigrations(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig(testutil.PostgresURL(t), testutil.RedisURL(t))
	a, err := app.New(ctx, cfg, logging.New(&bytes.Buffer{}, "error", "json"), app.Options{SkipBootstrap: true})
	if err != nil {
		t.Fatalf("app.New on an empty database: %v", err)
	}
	defer a.Close()
	if _, err := app.Migrate(ctx, a.Pool()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
}
