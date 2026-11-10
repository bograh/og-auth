// Package testutil starts real PostgreSQL and Redis containers for
// integration tests. Tests using it are skipped under `go test -short`.
package testutil

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	tcredis "github.com/testcontainers/testcontainers-go/modules/redis"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/og-auth/og-auth/server/internal/db"
)

const (
	postgresImage = "postgres:17-alpine"
	redisImage    = "redis:7-alpine"
)

// PostgresURL starts a throwaway PostgreSQL and returns its connection URL.
func PostgresURL(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("integration test: needs Docker (skipped with -short)")
	}
	ctx := context.Background()
	c, err := tcpostgres.Run(ctx, postgresImage,
		tcpostgres.WithDatabase("ogauth"),
		tcpostgres.WithUsername("ogauth"),
		tcpostgres.WithPassword("ogauth"),
		tcpostgres.BasicWaitStrategies(),
	)
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatalf("start postgres: %v", err)
	}
	url, err := c.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatalf("postgres url: %v", err)
	}
	return url
}

// Postgres starts a throwaway PostgreSQL and returns an open pool on an
// empty database (no migrations applied).
func Postgres(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	pool, err := db.Open(ctx, PostgresURL(t), 10)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// MigratedPostgres is Postgres with every migration applied.
func MigratedPostgres(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := Postgres(t)
	if _, err := db.Migrate(context.Background(), pool); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return pool
}

// RedisURL starts a throwaway Redis and returns its connection URL.
func RedisURL(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("integration test: needs Docker (skipped with -short)")
	}
	ctx := context.Background()
	c, err := tcredis.Run(ctx, redisImage)
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatalf("start redis: %v", err)
	}
	url, err := c.ConnectionString(ctx)
	if err != nil {
		t.Fatalf("redis url: %v", err)
	}
	return url
}

var (
	sharedOnce     sync.Once
	sharedPG       string
	sharedRedis    string
	sharedStartErr error
)

// Shared starts one PostgreSQL and one Redis for the whole test binary and
// returns their URLs. Tests sharing them must use unique data (emails,
// names). The containers are removed by the testcontainers reaper when the
// test process exits.
func Shared(t *testing.T) (postgresURL, redisURL string) {
	t.Helper()
	if testing.Short() {
		t.Skip("integration test: needs Docker (skipped with -short)")
	}
	sharedOnce.Do(func() {
		ctx := context.Background()
		pg, err := tcpostgres.Run(ctx, postgresImage,
			tcpostgres.WithDatabase("ogauth"), tcpostgres.WithUsername("ogauth"), tcpostgres.WithPassword("ogauth"),
			tcpostgres.BasicWaitStrategies())
		if err != nil {
			sharedStartErr = err
			return
		}
		if sharedPG, err = pg.ConnectionString(ctx, "sslmode=disable"); err != nil {
			sharedStartErr = err
			return
		}
		rd, err := tcredis.Run(ctx, redisImage)
		if err != nil {
			sharedStartErr = err
			return
		}
		sharedRedis, sharedStartErr = rd.ConnectionString(ctx)
	})
	if sharedStartErr != nil {
		t.Fatalf("start shared containers: %v", sharedStartErr)
	}
	return sharedPG, sharedRedis
}

// s3Image is an S3-compatible store for audit streaming tests. (MinIO no
// longer publishes public images.) It accepts any credentials.
const s3Image = "adobe/s3mock:5.2.3"

// S3 starts a throwaway S3-compatible server with bucket and returns its
// http://host:port endpoint.
func S3(t *testing.T, bucket string) string {
	t.Helper()
	if testing.Short() {
		t.Skip("integration test: needs Docker (skipped with -short)")
	}
	ctx := context.Background()
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        s3Image,
			ExposedPorts: []string{"9090/tcp"},
			Env:          map[string]string{"COM_ADOBE_TESTING_S3MOCK_STORE_INITIAL_BUCKETS": bucket},
			WaitingFor:   wait.ForHTTP("/").WithPort("9090/tcp").WithStatusCodeMatcher(func(int) bool { return true }),
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatalf("start s3: %v", err)
	}
	ep, err := c.PortEndpoint(ctx, "9090/tcp", "http")
	if err != nil {
		t.Fatalf("s3 endpoint: %v", err)
	}
	return ep
}
