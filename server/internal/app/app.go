// Package app assembles the server from its configuration: database, Redis,
// encryption, signing keys and the HTTP handler.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/og-auth/og-auth/server/internal/config"
	"github.com/og-auth/og-auth/server/internal/db"
	"github.com/og-auth/og-auth/server/internal/envelope"
	"github.com/og-auth/og-auth/server/internal/httpapi"
	"github.com/og-auth/og-auth/server/internal/keys"
)

// startupTimeout bounds connecting to dependencies and running migrations.
const startupTimeout = 2 * time.Minute

// App holds the live dependencies of a running server.
type App struct {
	cfg    *config.Config
	logger *slog.Logger
	pool   *pgxpool.Pool
	redis  *redis.Client
	keys   *keys.Manager
}

// Options adjusts how New prepares the application.
type Options struct {
	// SkipBootstrap leaves migrations and signing keys untouched; used by
	// CLI commands that manage those explicitly.
	SkipBootstrap bool
}

// New connects to PostgreSQL and Redis and, unless skipped, applies pending
// migrations (when database.migrate_on_boot is set) and ensures signing keys
// exist. Call Close when done.
func New(ctx context.Context, cfg *config.Config, logger *slog.Logger, opts Options) (*App, error) {
	ctx, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()

	masterKey, err := cfg.MasterKeyBytes()
	if err != nil {
		return nil, err
	}
	kp, err := envelope.NewLocalKeyProvider(masterKey)
	clear(masterKey)
	if err != nil {
		return nil, err
	}

	pool, err := db.Open(ctx, cfg.Database.URL.Reveal(), cfg.Database.MaxConns)
	if err != nil {
		return nil, err
	}
	a := &App{cfg: cfg, logger: logger, pool: pool}

	redisOpts, err := redis.ParseURL(cfg.Redis.URL.Reveal())
	if err != nil {
		a.Close()
		// The parse error can echo the URL, which may contain a password.
		return nil, errors.New("app: invalid redis URL")
	}
	a.redis = redis.NewClient(redisOpts)

	a.keys, err = keys.NewManager(pool, envelope.New(kp), keys.Options{
		Alg:            cfg.Tokens.SigningAlg,
		AccessTokenTTL: cfg.Tokens.AccessTTL,
	})
	if err != nil {
		a.Close()
		return nil, err
	}

	if opts.SkipBootstrap {
		return a, nil
	}
	if cfg.Database.MigrateOnBoot {
		applied, err := db.Migrate(ctx, pool)
		if err != nil {
			a.Close()
			return nil, err
		}
		logger.Info("database migrations applied", slog.Int("count", applied))
	}
	if err := a.keys.Bootstrap(ctx); err != nil {
		a.Close()
		return nil, fmt.Errorf("app: bootstrap signing keys: %w", err)
	}
	return a, nil
}

// Pool exposes the database pool to CLI commands.
func (a *App) Pool() *pgxpool.Pool { return a.pool }

// Keys exposes the signing key manager to CLI commands.
func (a *App) Keys() *keys.Manager { return a.keys }

// Handler returns the HTTP handler.
func (a *App) Handler() http.Handler {
	return httpapi.NewHandler(httpapi.Deps{
		Logger:   a.logger,
		Postgres: httpapi.PingerFunc(a.pool.Ping),
		Redis:    httpapi.PingerFunc(func(ctx context.Context) error { return a.redis.Ping(ctx).Err() }),
		Keys:     a.keys,
		HSTS:     a.cfg.IsProduction(),
	})
}

// Serve listens on the configured address until ctx is cancelled, then
// drains in-flight requests for up to server.shutdown_timeout.
func (a *App) Serve(ctx context.Context) error {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", a.cfg.Server.Addr)
	if err != nil {
		return fmt.Errorf("app: listen on %s: %w", a.cfg.Server.Addr, err)
	}
	return a.ServeListener(ctx, ln)
}

// ServeListener is Serve on an existing listener.
func (a *App) ServeListener(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           a.Handler(),
		ReadTimeout:       a.cfg.Server.ReadTimeout,
		ReadHeaderTimeout: min(a.cfg.Server.ReadTimeout, 10*time.Second),
		WriteTimeout:      a.cfg.Server.WriteTimeout,
		IdleTimeout:       a.cfg.Server.IdleTimeout,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(a.logger.Handler(), slog.LevelWarn),
	}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()
	a.logger.Info("server listening", slog.String("addr", ln.Addr().String()), slog.String("issuer", a.cfg.Issuer()), slog.String("env", a.cfg.Env))

	select {
	case err := <-errCh:
		return fmt.Errorf("app: serve: %w", err)
	case <-ctx.Done():
	}

	a.logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), a.cfg.Server.ShutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("app: graceful shutdown: %w", err)
	}
	return nil
}

// Close releases database and Redis connections.
func (a *App) Close() {
	if a.redis != nil {
		_ = a.redis.Close()
	}
	if a.pool != nil {
		a.pool.Close()
	}
}
