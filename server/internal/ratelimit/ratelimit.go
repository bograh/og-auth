// Package ratelimit implements sliding-window rate limits and progressive
// account lockout (SEC-3, SEC-4) on Redis, degrading to per-node in-memory
// counters when Redis is unavailable (PRD §9.3.3).
package ratelimit

import (
	"context"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// store is the minimal counter interface both backends provide.
type store interface {
	// incr increments key, setting ttl when the key is created.
	incr(ctx context.Context, key string, ttl time.Duration) (int64, error)
	get(ctx context.Context, key string) (int64, error)
	set(ctx context.Context, key string, ttl time.Duration) error
	ttl(ctx context.Context, key string) (time.Duration, error)
	del(ctx context.Context, keys ...string) error
}

// Limiter enforces rate limits and lockouts.
type Limiter struct {
	primary  store
	fallback *memStore
	logger   *slog.Logger
	now      func() time.Time

	mu       sync.Mutex
	lastWarn time.Time
}

// New returns a Limiter. rdb may be nil, in which case only the in-memory
// backend is used (single-node deployments and tests).
func New(rdb *redis.Client, logger *slog.Logger) *Limiter {
	l := &Limiter{fallback: newMemStore(), logger: logger, now: time.Now}
	if rdb != nil {
		l.primary = redisStore{rdb}
	}
	return l
}

// do runs fn against Redis, falling back to memory on any Redis error.
func do[T any](l *Limiter, fn func(store) (T, error)) T {
	if l.primary != nil {
		v, err := fn(l.primary)
		if err == nil {
			return v
		}
		l.mu.Lock()
		if l.now().Sub(l.lastWarn) > time.Minute {
			l.lastWarn = l.now()
			l.logger.Warn("rate limiter: redis unavailable, using in-memory limits on this node", slog.Any("err", err))
		}
		l.mu.Unlock()
	}
	v, _ := fn(l.fallback)
	return v
}

// Allow records one event for key and reports whether it is within limit
// events per window. When it is not, retryAfter says how long to wait.
//
// The count is a sliding-window estimate: the current fixed window plus the
// previous one weighted by how much of it still overlaps.
func (l *Limiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (ok bool, retryAfter time.Duration) {
	now := l.now()
	idx := now.UnixNano() / int64(window)
	elapsed := time.Duration(now.UnixNano() % int64(window))
	curKey := "rl:" + key + ":" + strconv.FormatInt(idx, 10)
	prevKey := "rl:" + key + ":" + strconv.FormatInt(idx-1, 10)

	type counts struct{ cur, prev int64 }
	c := do(l, func(s store) (counts, error) {
		cur, err := s.incr(ctx, curKey, 2*window)
		if err != nil {
			return counts{}, err
		}
		prev, err := s.get(ctx, prevKey)
		return counts{cur, prev}, err
	})
	weight := float64(window-elapsed) / float64(window)
	if float64(c.prev)*weight+float64(c.cur) <= float64(limit) {
		return true, 0
	}
	return false, max(window-elapsed, time.Second)
}

// Lockout thresholds: the first maxFreeFailures failures cost nothing; each
// one after that doubles the lock, up to maxLock. Counters expire after
// failureMemory without failures.
const (
	maxFreeFailures = 5
	baseLock        = 30 * time.Second
	maxLock         = 15 * time.Minute
	failureMemory   = 15 * time.Minute
)

// Locked reports whether subject is currently locked out, and for how long.
func (l *Limiter) Locked(ctx context.Context, subject string) (bool, time.Duration) {
	ttl := do(l, func(s store) (time.Duration, error) { return s.ttl(ctx, "lockout:until:"+subject) })
	return ttl > 0, ttl
}

// RecordFailure counts a failed attempt for subject and locks it once the
// threshold is passed. It returns the lock duration, if any.
func (l *Limiter) RecordFailure(ctx context.Context, subject string) time.Duration {
	return do(l, func(s store) (time.Duration, error) {
		n, err := s.incr(ctx, "lockout:"+subject, failureMemory)
		if err != nil || n < maxFreeFailures {
			return 0, err
		}
		lock := maxLock
		if shift := n - maxFreeFailures; shift < 10 {
			lock = min(baseLock<<shift, maxLock)
		}
		return lock, s.set(ctx, "lockout:until:"+subject, lock)
	})
}

// Reset clears failures and any lock for subject after a success.
func (l *Limiter) Reset(ctx context.Context, subject string) {
	do(l, func(s store) (struct{}, error) {
		return struct{}{}, s.del(ctx, "lockout:"+subject, "lockout:until:"+subject)
	})
}

type redisStore struct{ rdb *redis.Client }

var incrScript = redis.NewScript(`
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
return n`)

func (r redisStore) incr(ctx context.Context, key string, ttl time.Duration) (int64, error) {
	return incrScript.Run(ctx, r.rdb, []string{key}, ttl.Milliseconds()).Int64()
}

func (r redisStore) get(ctx context.Context, key string) (int64, error) {
	n, err := r.rdb.Get(ctx, key).Int64()
	if err == redis.Nil { //nolint:errorlint // go-redis documents comparing redis.Nil directly
		return 0, nil
	}
	return n, err
}

func (r redisStore) set(ctx context.Context, key string, ttl time.Duration) error {
	return r.rdb.Set(ctx, key, 1, ttl).Err()
}

func (r redisStore) ttl(ctx context.Context, key string) (time.Duration, error) {
	d, err := r.rdb.PTTL(ctx, key).Result()
	if err != nil || d < 0 {
		return 0, err
	}
	return d, nil
}

func (r redisStore) del(ctx context.Context, keys ...string) error {
	return r.rdb.Del(ctx, keys...).Err()
}

type memEntry struct {
	n       int64
	expires time.Time
}

type memStore struct {
	mu      sync.Mutex
	entries map[string]memEntry
	now     func() time.Time
	ops     int
}

func newMemStore() *memStore { return &memStore{entries: map[string]memEntry{}, now: time.Now} }

// live returns the entry if present and unexpired. Callers hold mu.
func (m *memStore) live(key string) (memEntry, bool) {
	e, ok := m.entries[key]
	if !ok || !m.now().Before(e.expires) {
		delete(m.entries, key)
		return memEntry{}, false
	}
	return e, true
}

// sweep bounds memory by dropping expired entries every so often.
func (m *memStore) sweep() {
	if m.ops++; m.ops%1024 != 0 {
		return
	}
	now := m.now()
	for k, e := range m.entries {
		if !now.Before(e.expires) {
			delete(m.entries, k)
		}
	}
}

func (m *memStore) incr(_ context.Context, key string, ttl time.Duration) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sweep()
	e, ok := m.live(key)
	if !ok {
		e = memEntry{expires: m.now().Add(ttl)}
	}
	e.n++
	m.entries[key] = e
	return e.n, nil
}

func (m *memStore) get(_ context.Context, key string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, _ := m.live(key)
	return e.n, nil
}

func (m *memStore) set(_ context.Context, key string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries[key] = memEntry{n: 1, expires: m.now().Add(ttl)}
	return nil
}

func (m *memStore) ttl(_ context.Context, key string) (time.Duration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.live(key)
	if !ok {
		return 0, nil
	}
	return e.expires.Sub(m.now()), nil
}

func (m *memStore) del(_ context.Context, keys ...string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range keys {
		delete(m.entries, k)
	}
	return nil
}
