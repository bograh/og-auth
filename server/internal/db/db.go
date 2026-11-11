// Package db owns the PostgreSQL connection pool and schema migrations.
package db

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"github.com/og-auth/og-auth/server/migrations"
)

// Open creates a connection pool and verifies connectivity. The URL is a
// secret: errors from this function never include it.
//
// configure, if not nil, adjusts the pool config (e.g. adds a tracer).
func Open(ctx context.Context, url string, maxConns int, configure ...func(*pgxpool.Config)) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		// pgx parse errors can echo the connection string; do not wrap them.
		return nil, errors.New("db: invalid database URL")
	}
	if maxConns > 0 {
		cfg.MaxConns = int32(min(maxConns, 1<<20))
	}
	cfg.MaxConnIdleTime = 5 * time.Minute
	for _, c := range configure {
		c(cfg)
	}

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, errors.New("db: could not create connection pool")
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("db: ping %s:%d: %w", cfg.ConnConfig.Host, cfg.ConnConfig.Port, scrub(err))
	}
	return pool, nil
}

// scrub drops pgx connect errors' detail, which can include the DSN.
func scrub(err error) error {
	var ce interface{ Unwrap() error }
	if errors.As(err, &ce) && ce.Unwrap() != nil {
		return ce.Unwrap()
	}
	return errors.New("connection failed")
}

// Migrate applies all pending migrations. A PostgreSQL advisory lock makes it
// safe for several nodes to boot at once.
func Migrate(ctx context.Context, pool *pgxpool.Pool) (applied int, err error) {
	p, closeFn, err := provider(pool)
	if err != nil {
		return 0, err
	}
	defer closeFn()
	results, err := p.Up(ctx)
	if err != nil {
		return len(results), fmt.Errorf("db: migrate up: %w", err)
	}
	return len(results), nil
}

// MigrateDown rolls back the most recent migration. Development use only.
func MigrateDown(ctx context.Context, pool *pgxpool.Pool) error {
	p, closeFn, err := provider(pool)
	if err != nil {
		return err
	}
	defer closeFn()
	if _, err := p.Down(ctx); err != nil {
		return fmt.Errorf("db: migrate down: %w", err)
	}
	return nil
}

// Version returns the current and latest-available schema versions.
func Version(ctx context.Context, pool *pgxpool.Pool) (current, target int64, err error) {
	p, closeFn, err := provider(pool)
	if err != nil {
		return 0, 0, err
	}
	defer closeFn()
	return p.GetVersions(ctx)
}

func provider(pool *pgxpool.Pool) (*goose.Provider, func(), error) {
	sqlDB := stdlib.OpenDBFromPool(pool)
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		_ = sqlDB.Close()
		return nil, nil, fmt.Errorf("db: migration locker: %w", err)
	}
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations.FS, goose.WithSessionLocker(locker))
	if err != nil {
		_ = sqlDB.Close()
		return nil, nil, fmt.Errorf("db: migration provider: %w", err)
	}
	return p, func() { _ = sqlDB.Close() }, nil
}
