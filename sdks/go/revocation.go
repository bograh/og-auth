package ogauth

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Timing knobs; variables so tests can shorten them.
var (
	// pollInterval is the fallback cadence while the stream is down (§6.4).
	pollInterval = 15 * time.Second
	// streamIdleTimeout treats a silent stream as dead; the server sends a
	// heartbeat every 15 s.
	streamIdleTimeout = 45 * time.Second
)

const defaultRetention = time.Hour

// revocations is the in-memory list strict mode checks on every request. It
// only needs entries for as long as a revoked session's access token could
// still be alive, so it stays small.
type revocations struct {
	cfg Config
	log *slog.Logger
	now func() time.Time

	mu sync.RWMutex
	// sessions maps a revoked session ID to when the entry can be dropped.
	sessions map[string]time.Time
	// users maps a user ID to the instant before which their tokens are invalid.
	users map[string]time.Time
	// globalValidAfter is the kill switch: no token issued before it is valid.
	globalValidAfter time.Time
	keys             *keySet
	lastSync         time.Time
	lastEvent        string
	retention        time.Duration
	asOf             time.Time
}

func newRevocations(cfg Config, log *slog.Logger) *revocations {
	return &revocations{
		cfg: cfg, log: log, now: time.Now, retention: defaultRetention,
		sessions: map[string]time.Time{}, users: map[string]time.Time{},
	}
}

// check decides whether a verified token is revoked.
func (r *revocations) check(c *Claims, now time.Time) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if _, revoked := r.sessions[c.SessionID]; revoked {
		return ErrRevoked
	}
	if validAfter, ok := r.users[c.Subject]; ok && c.IssuedAt.Before(validAfter) {
		return ErrRevoked
	}
	if c.IssuedAt.Before(r.globalValidAfter) {
		return ErrRevoked
	}
	// Not listed. That only means "not revoked" if the list is current.
	if !r.cfg.FailOpen && now.Sub(r.lastSync) > r.cfg.MaxStaleness {
		return ErrRevocationUnavailable
	}
	return nil
}

func (r *revocations) addSession(sid string, revokedAt time.Time) {
	r.mu.Lock()
	r.sessions[sid] = revokedAt.Add(r.retention)
	r.mu.Unlock()
}

func (r *revocations) addUser(userID string, validAfter time.Time) {
	r.mu.Lock()
	if validAfter.After(r.users[userID]) {
		r.users[userID] = validAfter
	}
	r.mu.Unlock()
}

// touch records proof that the list is current.
func (r *revocations) touch() {
	r.mu.Lock()
	r.lastSync = r.now()
	r.mu.Unlock()
}

// prune drops entries whose tokens have certainly expired.
func (r *revocations) prune() {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	for sid, until := range r.sessions {
		if now.After(until) {
			delete(r.sessions, sid)
		}
	}
	for uid, validAfter := range r.users {
		if now.After(validAfter.Add(r.retention)) {
			delete(r.users, uid)
		}
	}
}

func (r *revocations) request(ctx context.Context, path string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.cfg.Issuer+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+r.cfg.APIKey)
	return req, nil
}

type sessionRevocation struct {
	SID       string    `json:"sid"`
	RevokedAt time.Time `json:"revoked_at"`
}

type userRevocation struct {
	UserID           string    `json:"user_id"`
	TokensValidAfter time.Time `json:"tokens_valid_after"`
}

// sync loads the snapshot of recent revocations.
func (r *revocations) sync(ctx context.Context) error {
	path := "/v1/revocations"
	r.mu.RLock()
	if !r.asOf.IsZero() {
		// Overlap a little; applying a revocation twice is harmless.
		path += "?since=" + r.asOf.Add(-5*time.Second).UTC().Format(time.RFC3339)
	}
	r.mu.RUnlock()

	req, err := r.request(ctx, path)
	if err != nil {
		return err
	}
	res, err := r.cfg.HTTPClient.Do(req)
	if err != nil {
		return errors.New("revocation snapshot request failed")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("revocation snapshot returned status %d (does the API key have the revocations:read scope?)", res.StatusCode)
	}
	var snap struct {
		AsOf           time.Time           `json:"as_of"`
		AccessTokenTTL int                 `json:"access_token_ttl"`
		Sessions       []sessionRevocation `json:"sessions"`
		Users          []userRevocation    `json:"users"`
		Global         *time.Time          `json:"global_valid_after"`
		RevokedKeys    []string            `json:"revoked_keys"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<20)).Decode(&snap); err != nil {
		return fmt.Errorf("decode revocation snapshot: %w", err)
	}
	r.mu.Lock()
	if snap.AccessTokenTTL > 0 {
		r.retention = time.Duration(snap.AccessTokenTTL) * time.Second
	}
	r.asOf = snap.AsOf
	r.mu.Unlock()
	for _, s := range snap.Sessions {
		r.addSession(s.SID, s.RevokedAt)
	}
	for _, u := range snap.Users {
		r.addUser(u.UserID, u.TokensValidAfter)
	}
	if snap.Global != nil {
		r.setGlobal(*snap.Global)
	}
	for _, kid := range snap.RevokedKeys {
		r.revokeKey(kid)
	}
	r.touch()
	return nil
}

// run keeps the list current until ctx is cancelled: it holds the event
// stream open, and whenever the stream is down it polls the snapshot
// instead, reconnecting with backoff.
func (r *revocations) run(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		started := r.now()
		err := r.stream(ctx)
		if ctx.Err() != nil {
			return
		}
		if r.now().Sub(started) > time.Minute {
			backoff = time.Second // it worked for a while; reconnect promptly
		}
		if err != nil {
			r.log.Warn("ogauth: revocation stream interrupted; polling until it reconnects", slog.Any("err", err))
		}
		// Cover the gap, then wait before reconnecting.
		if err := r.sync(ctx); err != nil && ctx.Err() == nil {
			r.log.Warn("ogauth: revocation poll failed", slog.Any("err", err))
		}
		r.prune()
		select {
		case <-ctx.Done():
			return
		case <-time.After(min(backoff, pollInterval)):
		}
		backoff = min(backoff*2, pollInterval)
	}
}

// stream consumes Server-Sent Events until the connection ends.
func (r *revocations) stream(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := r.request(ctx, "/v1/revocations/stream")
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	r.mu.RLock()
	if r.lastEvent != "" {
		req.Header.Set("Last-Event-ID", r.lastEvent)
	}
	r.mu.RUnlock()

	// No overall client timeout applies to a stream; a watchdog closes it
	// if the server goes quiet.
	client := *r.cfg.HTTPClient
	client.Timeout = 0
	res, err := client.Do(req)
	if err != nil {
		return errors.New("stream request failed")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("stream returned status %d", res.StatusCode)
	}
	r.touch()

	alive := make(chan struct{}, 1)
	go func() {
		timer := time.NewTimer(streamIdleTimeout)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-alive:
				timer.Reset(streamIdleTimeout)
			case <-timer.C:
				cancel() // unblocks the read below
				return
			}
		}
	}()

	sc := bufio.NewScanner(res.Body)
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	var id, event, data string
	for sc.Scan() {
		select {
		case alive <- struct{}{}:
		default:
		}
		// Any line, heartbeats included, proves the stream is live.
		r.touch()
		line := sc.Text()
		switch {
		case line == "":
			if event != "" {
				r.apply(event, data)
				if id != "" {
					r.mu.Lock()
					r.lastEvent = id
					r.mu.Unlock()
				}
			}
			id, event, data = "", "", ""
		case strings.HasPrefix(line, "id:"):
			id = strings.TrimSpace(line[3:])
		case strings.HasPrefix(line, "event:"):
			event = strings.TrimSpace(line[6:])
		case strings.HasPrefix(line, "data:"):
			data = strings.TrimSpace(line[5:])
		}
	}
	if err := sc.Err(); err != nil && ctx.Err() == nil {
		return errors.New("stream read failed")
	}
	return errors.New("stream closed by server")
}

func (r *revocations) apply(event, data string) {
	switch event {
	case "session_revoked":
		var s sessionRevocation
		if json.Unmarshal([]byte(data), &s) == nil && s.SID != "" {
			r.addSession(s.SID, s.RevokedAt)
		}
	case "user_revoked":
		var u userRevocation
		if json.Unmarshal([]byte(data), &u) == nil && u.UserID != "" {
			r.addUser(u.UserID, u.TokensValidAfter)
		}
	case "global_revoked":
		var g struct {
			ValidAfter time.Time `json:"valid_after"`
		}
		if json.Unmarshal([]byte(data), &g) == nil {
			r.setGlobal(g.ValidAfter)
		}
	case "key_revoked":
		var k struct {
			Kid string `json:"kid"`
		}
		if json.Unmarshal([]byte(data), &k) == nil && k.Kid != "" {
			r.revokeKey(k.Kid)
		}
	}
}

func (r *revocations) setGlobal(t time.Time) {
	r.mu.Lock()
	if t.After(r.globalValidAfter) {
		r.globalValidAfter = t
	}
	r.mu.Unlock()
}

func (r *revocations) revokeKey(kid string) {
	if r.keys != nil {
		r.keys.revoke(kid)
	}
}
