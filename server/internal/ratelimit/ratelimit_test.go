package ratelimit

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/og-auth/og-auth/server/internal/logging"
	"github.com/og-auth/og-auth/server/internal/testutil"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Advance(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.t = c.t.Add(d) }

// Start on a window boundary so the arithmetic in the tests is exact.
func newClock() *fakeClock { return &fakeClock{t: time.Unix(1_800_000_000, 0)} }

func memLimiter(c *fakeClock) *Limiter {
	l := New(nil, logging.New(&bytes.Buffer{}, "error", "json"))
	l.now, l.fallback.now = c.Now, c.Now
	return l
}

func TestAllowSlidingWindow(t *testing.T) {
	c := newClock()
	l := memLimiter(c)
	ctx := context.Background()
	for i := range 5 {
		if ok, _ := l.Allow(ctx, "signin:acct", 5, time.Minute); !ok {
			t.Fatalf("attempt %d denied within limit", i+1)
		}
	}
	ok, retry := l.Allow(ctx, "signin:acct", 5, time.Minute)
	if ok || retry <= 0 || retry > time.Minute {
		t.Fatalf("6th attempt: ok=%v retry=%v", ok, retry)
	}
	// Other keys are independent.
	if ok, _ := l.Allow(ctx, "signin:other", 5, time.Minute); !ok {
		t.Fatal("unrelated key was limited")
	}
	// Just into the next window the previous one still counts almost fully,
	// so a burst straddling the boundary cannot double the allowed rate.
	c.Advance(time.Minute + time.Second)
	if ok, _ := l.Allow(ctx, "signin:acct", 5, time.Minute); ok {
		t.Fatal("window boundary allowed a double burst")
	}
	// Two full windows later the key is clean again.
	c.Advance(2 * time.Minute)
	if ok, _ := l.Allow(ctx, "signin:acct", 5, time.Minute); !ok {
		t.Fatal("limit did not recover")
	}
}

func TestProgressiveLockout(t *testing.T) {
	c := newClock()
	l := memLimiter(c)
	ctx := context.Background()

	for i := range maxFreeFailures - 1 {
		if d := l.RecordFailure(ctx, "user-1"); d != 0 {
			t.Fatalf("failure %d locked the account early (%v)", i+1, d)
		}
	}
	if locked, _ := l.Locked(ctx, "user-1"); locked {
		t.Fatal("locked before threshold")
	}

	// Each further failure doubles the lock.
	want := baseLock
	for i := range 4 {
		if d := l.RecordFailure(ctx, "user-1"); d != want {
			t.Fatalf("lock %d = %v, want %v", i+1, d, want)
		}
		if locked, left := l.Locked(ctx, "user-1"); !locked || left > want {
			t.Fatalf("not locked after threshold (left=%v)", left)
		}
		want *= 2
	}
	// The lock is capped.
	for range 20 {
		if d := l.RecordFailure(ctx, "user-1"); d > maxLock {
			t.Fatalf("lock %v exceeds cap %v", d, maxLock)
		}
	}
	if locked, _ := l.Locked(ctx, "user-2"); locked {
		t.Fatal("lockout leaked to another subject")
	}

	// A lock expires on its own, and a success clears the history.
	c.Advance(maxLock + time.Second)
	if locked, _ := l.Locked(ctx, "user-1"); locked {
		t.Fatal("lock did not expire")
	}
	l.RecordFailure(ctx, "user-3")
	l.Reset(ctx, "user-3")
	for range maxFreeFailures - 1 {
		if d := l.RecordFailure(ctx, "user-3"); d != 0 {
			t.Fatal("Reset did not clear failure history")
		}
	}
}

func TestRedisBackend(t *testing.T) {
	opts, err := redis.ParseURL(testutil.RedisURL(t))
	if err != nil {
		t.Fatal(err)
	}
	rdb := redis.NewClient(opts)
	defer rdb.Close()
	ctx := context.Background()
	l := New(rdb, logging.New(&bytes.Buffer{}, "error", "json"))

	for i := range 3 {
		if ok, _ := l.Allow(ctx, "ip:203.0.113.9", 3, time.Hour); !ok {
			t.Fatalf("attempt %d denied", i+1)
		}
	}
	if ok, retry := l.Allow(ctx, "ip:203.0.113.9", 3, time.Hour); ok || retry <= 0 {
		t.Fatalf("limit not enforced on redis (retry=%v)", retry)
	}
	// Counters live in Redis, so a second node sees them.
	other := New(rdb, logging.New(&bytes.Buffer{}, "error", "json"))
	if ok, _ := other.Allow(ctx, "ip:203.0.113.9", 3, time.Hour); ok {
		t.Fatal("limit not shared across nodes")
	}

	for range maxFreeFailures {
		l.RecordFailure(ctx, "u")
	}
	if locked, left := other.Locked(ctx, "u"); !locked || left <= 0 || left > baseLock {
		t.Fatalf("lockout not shared: locked=%v left=%v", locked, left)
	}
	l.Reset(ctx, "u")
	if locked, _ := other.Locked(ctx, "u"); locked {
		t.Fatal("reset not shared")
	}
}

func TestFallsBackToMemoryWhenRedisIsDown(t *testing.T) {
	rdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: 200 * time.Millisecond, MaxRetries: -1})
	defer rdb.Close()
	var logs bytes.Buffer
	l := New(rdb, logging.New(&logs, "warn", "json"))
	ctx := context.Background()
	for i := range 2 {
		if ok, _ := l.Allow(ctx, "k", 2, time.Hour); !ok {
			t.Fatalf("attempt %d denied", i+1)
		}
	}
	// Limits must still be enforced, not silently disabled.
	if ok, _ := l.Allow(ctx, "k", 2, time.Hour); ok {
		t.Fatal("limit not enforced during redis outage")
	}
	if n := bytes.Count(logs.Bytes(), []byte("redis unavailable")); n != 1 {
		t.Fatalf("want exactly one throttled warning, got %d", n)
	}
}
