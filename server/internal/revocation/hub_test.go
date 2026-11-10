package revocation

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/og-auth/og-auth/server/internal/logging"
	"github.com/og-auth/og-auth/server/internal/testutil"
)

type fakeSource struct {
	mu     sync.Mutex
	events []Event
}

func (f *fakeSource) add(ev Event) { f.mu.Lock(); f.events = append(f.events, ev); f.mu.Unlock() }

func (f *fakeSource) RevocationsSince(_ context.Context, since time.Time) ([]Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Event
	for _, ev := range f.events {
		if !ev.At.Before(since) {
			out = append(out, ev)
		}
	}
	return out, nil
}

func quiet() *bytes.Buffer { return &bytes.Buffer{} }

func sessionEvent() Event {
	return Event{Type: TypeSession, ID: uuid.New(), At: time.Now().UTC().Truncate(time.Millisecond), Reason: "admin"}
}

func recv(t *testing.T, ch <-chan Event, within time.Duration) Event {
	t.Helper()
	select {
	case ev, ok := <-ch:
		if !ok {
			t.Fatal("subscription closed")
		}
		return ev
	case <-time.After(within):
		t.Fatalf("no event within %v", within)
		return Event{}
	}
}

func expectNone(t *testing.T, ch <-chan Event) {
	t.Helper()
	select {
	case ev, ok := <-ch:
		if ok {
			t.Fatalf("unexpected event %+v", ev)
		}
	case <-time.After(150 * time.Millisecond):
	}
}

func TestLocalFanOutWithoutRedis(t *testing.T) {
	h := NewHub(nil, &fakeSource{}, logging.New(quiet(), "error", "json"))
	a, cancelA := h.Subscribe()
	b, cancelB := h.Subscribe()
	defer cancelB()

	ev := sessionEvent()
	h.Publish(context.Background(), ev)
	if got := recv(t, a, time.Second); got != ev {
		t.Fatalf("a got %+v", got)
	}
	if got := recv(t, b, time.Second); got != ev {
		t.Fatalf("b got %+v", got)
	}

	// The same revocation arriving twice is delivered once.
	h.Publish(context.Background(), ev)
	expectNone(t, a)

	cancelA()
	cancelA() // idempotent
	if _, open := <-a; open {
		t.Fatal("channel not closed on cancel")
	}
	h.Publish(context.Background(), sessionEvent())
	recv(t, b, time.Second)
}

func TestSlowSubscriberIsDisconnectedNotSilentlyStarved(t *testing.T) {
	h := NewHub(nil, &fakeSource{}, logging.New(quiet(), "error", "json"))
	slow, cancel := h.Subscribe()
	defer cancel()
	for range subscriberBuffer + 1 {
		h.Publish(context.Background(), sessionEvent())
	}
	n := 0
	for range slow {
		n++
	}
	// Buffered events are still readable, then the channel closes so the
	// client knows to reconnect and resync.
	if n != subscriberBuffer {
		t.Fatalf("read %d buffered events, want %d", n, subscriberBuffer)
	}
}

func TestCrossNodeDeliveryThroughRedis(t *testing.T) {
	opts, err := redis.ParseURL(testutil.RedisURL(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	newNode := func() *Hub {
		rdb := redis.NewClient(opts)
		t.Cleanup(func() { _ = rdb.Close() })
		h := NewHub(rdb, &fakeSource{}, logging.New(quiet(), "error", "json"))
		go h.Run(ctx)
		return h
	}
	node1, node2 := newNode(), newNode()
	sub1, c1 := node1.Subscribe()
	defer c1()
	sub2, c2 := node2.Subscribe()
	defer c2()

	// Wait until both nodes are subscribed in Redis.
	deadline := time.Now().Add(5 * time.Second)
	for {
		n, _ := node1.rdb.PubSubNumSub(ctx, Channel).Result()
		if n[Channel] >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("nodes did not subscribe")
		}
		time.Sleep(20 * time.Millisecond)
	}

	ev := Event{Type: TypeUser, ID: uuid.New(), At: time.Now().UTC().Truncate(time.Second)}
	start := time.Now()
	node1.Publish(ctx, ev)
	if got := recv(t, sub2, 2*time.Second); got != ev {
		t.Fatalf("node2 got %+v", got)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("cross-node propagation took %v, want well under the 5 s budget", d)
	}
	// The publishing node delivers locally exactly once (no echo from Redis).
	if got := recv(t, sub1, time.Second); got != ev {
		t.Fatalf("node1 got %+v", got)
	}
	expectNone(t, sub1)
}

func TestFallsBackToPollingWhenRedisIsDown(t *testing.T) {
	rdb := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", DialTimeout: 100 * time.Millisecond, MaxRetries: -1})
	defer rdb.Close()
	src := &fakeSource{}
	h := NewHub(rdb, src, logging.New(quiet(), "error", "json"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.Run(ctx)
	sub, c := h.Subscribe()
	defer c()

	// A revocation made on another node: durable in PostgreSQL, never seen on Pub/Sub.
	ev := sessionEvent()
	src.add(ev)
	if got := recv(t, sub, 4*pollInterval); got != ev {
		t.Fatalf("got %+v", got)
	}
	// Polling overlaps windows; the event must not be redelivered.
	select {
	case dup := <-sub:
		t.Fatalf("event redelivered by a later poll: %+v", dup)
	case <-time.After(2*pollInterval + 500*time.Millisecond):
	}
}
