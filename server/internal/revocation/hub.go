// Package revocation fans session and user revocations out to every API
// node and on to connected SDKs (PRD §6.4).
//
// PostgreSQL is the source of truth. Redis Pub/Sub carries events between
// nodes for low latency; if Redis is unreachable the hub polls PostgreSQL
// instead, so revocations still propagate, only a little slower.
package revocation

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

// Channel is the Redis Pub/Sub channel (§6.6).
const Channel = "og:revocations"

// Event types, also used as SSE event names.
const (
	TypeSession = "session_revoked"
	TypeUser    = "user_revoked"
	// TypeGlobal invalidates every token issued before At (REV-4 kill switch).
	TypeGlobal = "global_revoked"
	// TypeKey withdraws a signing key; Kid names it (REV-8).
	TypeKey = "key_revoked"
)

const (
	subscriberBuffer = 256
	// pollInterval is the PostgreSQL fallback cadence while Redis is down.
	pollInterval = 2 * time.Second
	dedupeWindow = 2 * time.Minute
)

// Event is one revocation. For TypeSession, ID is the session ID and At is
// when it was revoked. For TypeUser, ID is the user ID and At is the instant
// before which every token of that user is invalid.
type Event struct {
	Type   string    `json:"type"`
	ID     uuid.UUID `json:"id"`
	At     time.Time `json:"at"`
	Reason string    `json:"reason,omitempty"`
	Kid    string    `json:"kid,omitempty"`
	// Project the revocation belongs to; uuid.Nil for instance-wide events
	// (the instance kill switch, signing keys), which apply to every project.
	Project uuid.UUID `json:"project,omitzero"`
}

// AppliesTo reports whether a subscriber scoped to project should see ev.
func (e Event) AppliesTo(project uuid.UUID) bool {
	return e.Project == uuid.Nil || e.Project == project
}

func (e Event) key() string {
	return e.Type + e.ID.String() + e.Kid + e.At.UTC().Format(time.RFC3339Nano)
}

type envelope struct {
	Origin string `json:"origin"`
	Event  Event  `json:"event"`
}

// Source reads revocations from the source of truth.
type Source interface {
	RevocationsSince(ctx context.Context, since time.Time) ([]Event, error)
}

// Hub distributes revocation events to local subscribers.
type Hub struct {
	rdb    *redis.Client // may be nil: single-node mode
	source Source
	logger *slog.Logger
	nodeID string

	mu   sync.Mutex
	subs map[chan Event]struct{}
	seen map[string]time.Time
}

// NewHub returns a Hub. Call Run to receive events from other nodes.
func NewHub(rdb *redis.Client, source Source, logger *slog.Logger) *Hub {
	return &Hub{
		rdb: rdb, source: source, logger: logger, nodeID: uuid.NewString(),
		subs: map[chan Event]struct{}{}, seen: map[string]time.Time{},
	}
}

// Subscribe returns a channel of events and a cancel function. The channel
// is closed on cancel, or if the subscriber falls so far behind that events
// would be dropped; a closed channel means "reconnect and resync".
func (h *Hub) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, subscriberBuffer)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if _, ok := h.subs[ch]; ok {
			delete(h.subs, ch)
			close(ch)
		}
	}
}

// Publish delivers ev to subscribers on this node immediately and to other
// nodes through Redis. It never fails: the revocation is already durable in
// PostgreSQL, and nodes that miss the message catch up by polling.
func (h *Hub) Publish(ctx context.Context, ev Event) {
	h.deliver(ev)
	if h.rdb == nil {
		return
	}
	payload, err := json.Marshal(envelope{Origin: h.nodeID, Event: ev})
	if err != nil {
		return
	}
	if err := h.rdb.Publish(ctx, Channel, payload).Err(); err != nil {
		h.logger.Warn("revocation: redis publish failed; other nodes will catch up by polling", slog.Any("err", err))
	}
}

// deliver broadcasts ev locally once, however many paths it arrives by.
func (h *Hub) deliver(ev Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	key := ev.key()
	if _, dup := h.seen[key]; dup {
		return
	}
	h.seen[key] = now
	if len(h.seen) > 4096 {
		for k, t := range h.seen {
			if now.Sub(t) > dedupeWindow {
				delete(h.seen, k)
			}
		}
	}
	for ch := range h.subs {
		select {
		case ch <- ev:
		default:
			// Too slow: drop the subscriber rather than drop an event silently.
			delete(h.subs, ch)
			close(ch)
		}
	}
}

// Run bridges Redis Pub/Sub into the hub until ctx is cancelled, polling
// PostgreSQL whenever Redis is unreachable.
func (h *Hub) Run(ctx context.Context) {
	if h.rdb == nil {
		<-ctx.Done()
		return
	}
	sub := h.rdb.Subscribe(ctx, Channel)
	defer func() { _ = sub.Close() }()
	msgs := sub.Channel()

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	lastPoll := time.Now()
	redisDown := false

	for {
		select {
		case <-ctx.Done():
			return
		case msg, ok := <-msgs:
			if !ok {
				return
			}
			var env envelope
			if err := json.Unmarshal([]byte(msg.Payload), &env); err != nil || env.Origin == h.nodeID {
				continue
			}
			h.deliver(env.Event)
		case <-ticker.C:
			pingCtx, cancel := context.WithTimeout(ctx, time.Second)
			err := h.rdb.Ping(pingCtx).Err()
			cancel()
			if err == nil {
				if redisDown {
					h.logger.Info("revocation: redis reachable again")
					// Cover the gap between the last poll and resubscription.
					h.poll(ctx, lastPoll.Add(-pollInterval))
				}
				redisDown, lastPoll = false, time.Now()
				continue
			}
			if !redisDown {
				h.logger.Warn("revocation: redis unreachable, polling PostgreSQL for revocations", slog.Any("err", err))
			}
			redisDown = true
			since := lastPoll.Add(-pollInterval) // overlap; deliver() dedupes
			lastPoll = time.Now()
			h.poll(ctx, since)
		}
	}
}

func (h *Hub) poll(ctx context.Context, since time.Time) {
	events, err := h.source.RevocationsSince(ctx, since)
	if err != nil {
		h.logger.Warn("revocation: polling PostgreSQL failed", slog.Any("err", err))
		return
	}
	for _, ev := range events {
		h.deliver(ev)
	}
}
