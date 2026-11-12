package service

import (
	"context"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/db/dbgen"
)

// Short-lived caches for what every refresh reads but rarely changes
// (GAP-018): the app, the revocation epoch and the hook configuration.
// A miss loads through the caller's queries, which inside a transaction
// are the transaction's own connection, never the pool. This node forgets
// an entry as soon as it changes it; other nodes see the change within
// hotCacheTTL.

const hotCacheTTL = 5 * time.Second

type hotEntry[V any] struct {
	v  V
	at time.Time
}

type hotCache[K comparable, V any] struct {
	mu sync.Mutex
	m  map[K]hotEntry[V]
}

func (c *hotCache[K, V]) get(k K) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[k]
	if !ok || time.Since(e.at) >= hotCacheTTL {
		var zero V
		return zero, false
	}
	return e.v, true
}

func (c *hotCache[K, V]) put(k K, v V) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil || len(c.m) > 10_000 {
		c.m = map[K]hotEntry[V]{} // bounded: start over rather than track age
	}
	c.m[k] = hotEntry[V]{v: v, at: time.Now()}
}

func (c *hotCache[K, V]) clear() {
	c.mu.Lock()
	c.m = nil
	c.mu.Unlock()
}

type hookKey struct {
	project, app uuid.UUID
	kind         string
}

type hotCaches struct {
	apps   hotCache[uuid.UUID, dbgen.App]
	epochs hotCache[uuid.UUID, time.Time]
	hooks  hotCache[hookKey, *dbgen.ProjectHook]
	// SaaS plan checks on user creation: a project's workspace and plan,
	// and a workspace's monthly active users.
	quota hotCache[uuid.UUID, dbgen.ProjectQuotaInfoRow]
	mau   hotCache[uuid.UUID, int]
	// Whether a project's workspace is suspended (platform console).
	suspended hotCache[uuid.UUID, bool]
}

// cachedApp returns an app, from the cache when it's fresh.
func (s *Service) cachedApp(ctx context.Context, q *dbgen.Queries, id uuid.UUID) (dbgen.App, error) {
	if app, ok := s.hot.apps.get(id); ok {
		return app, nil
	}
	app, err := q.GetApp(ctx, id)
	if err != nil {
		return app, err
	}
	s.hot.apps.put(id, app)
	return app, nil
}

// cachedEpoch returns the project's revocation epoch (REV-4).
func (s *Service) cachedEpoch(ctx context.Context, q *dbgen.Queries, project uuid.UUID) (time.Time, error) {
	if at, ok := s.hot.epochs.get(project); ok {
		return at, nil
	}
	at, err := q.LatestRevocationEpoch(ctx, project)
	if notFound(err) {
		at, err = time.Time{}, nil
	}
	if err != nil {
		return at, err
	}
	s.hot.epochs.put(project, at)
	return at, nil
}

// forgetApps drops cached apps after one changes.
func (s *Service) forgetApps() { s.hot.apps.clear() }
