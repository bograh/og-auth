package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/og-auth/og-auth/server/internal/api"
	"github.com/og-auth/og-auth/server/internal/metrics"
	"github.com/og-auth/og-auth/server/internal/revocation"
	"github.com/og-auth/og-auth/server/internal/service"
)

const (
	sseHeartbeat = 15 * time.Second
	// sseMaxAge closes long-lived streams so the API key is re-checked.
	sseMaxAge = time.Hour
)

// snapshotSince clamps a requested start time to the revocation window:
// older revocations cannot matter, their access tokens have expired.
func (s *Server) snapshotSince(requested *time.Time, now time.Time) time.Time {
	earliest := now.Add(-s.deps.Service.RevocationWindow())
	if requested != nil && requested.After(earliest) {
		return *requested
	}
	return earliest
}

// GetRevocations handles GET /v1/revocations.
func (s *Server) GetRevocations(w http.ResponseWriter, r *http.Request, params api.GetRevocationsParams) {
	if _, ok := s.admin(w, r, service.ScopeRevocationsRead); !ok {
		return
	}
	now := time.Now().UTC()
	events, err := s.deps.Service.ProjectRevocationsSince(r.Context(), s.snapshotSince(params.Since, now))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := api.RevocationSnapshot{
		AsOf: now, AccessTokenTtl: int(s.deps.Service.RevocationWindow().Seconds()),
		Sessions: []api.SessionRevocation{}, Users: []api.UserRevocation{},
	}
	out.RevokedKeys = &[]string{}
	for _, ev := range events {
		switch ev.Type {
		case revocation.TypeUser:
			out.Users = append(out.Users, api.UserRevocation{UserId: ev.ID, TokensValidAfter: ev.At})
		case revocation.TypeGlobal:
			at := ev.At
			out.GlobalValidAfter = &at
		case revocation.TypeKey:
			*out.RevokedKeys = append(*out.RevokedKeys, ev.Kid)
		default:
			out.Sessions = append(out.Sessions, sessionRevocation(ev))
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func sessionRevocation(ev revocation.Event) api.SessionRevocation {
	out := api.SessionRevocation{Sid: ev.ID, RevokedAt: ev.At}
	if ev.Reason != "" {
		reason := api.RevocationReason(ev.Reason)
		out.Reason = &reason
	}
	return out
}

func writeSSE(w http.ResponseWriter, ev revocation.Event) error {
	var data any = sessionRevocation(ev)
	switch ev.Type {
	case revocation.TypeUser:
		data = api.UserRevocation{UserId: ev.ID, TokensValidAfter: ev.At}
	case revocation.TypeGlobal:
		data = map[string]any{"valid_after": ev.At}
	case revocation.TypeKey:
		data = map[string]any{"kid": ev.Kid}
	}
	payload, err := json.Marshal(data)
	if err != nil {
		return err
	}
	// The id is a timestamp; a reconnecting client sends it back as
	// Last-Event-ID to resume without a gap.
	_, err = fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.At.UnixMilli(), ev.Type, payload)
	return err
}

// StreamRevocations handles GET /v1/revocations/stream (Server-Sent Events).
func (s *Server) StreamRevocations(w http.ResponseWriter, r *http.Request, params api.StreamRevocationsParams) {
	if _, ok := s.admin(w, r, service.ScopeRevocationsRead); !ok {
		return
	}
	rc := http.NewResponseController(w)
	// The server's write timeout is sized for ordinary responses.
	if err := rc.SetWriteDeadline(time.Time{}); err != nil {
		writeProblem(w, r, http.StatusInternalServerError, "streaming_unsupported", "")
		return
	}

	// Subscribe before reading the backlog so nothing falls in between;
	// overlap is harmless because revocations are idempotent for clients.
	project, _ := service.ProjectFrom(r.Context())
	events, cancel := s.deps.Hub.Subscribe()
	defer cancel()
	metrics.RevocationStreams.Inc()
	defer metrics.RevocationStreams.Dec()

	now := time.Now().UTC()
	var resume *time.Time
	if params.LastEventID != nil {
		if ms, err := strconv.ParseInt(*params.LastEventID, 10, 64); err == nil {
			t := time.UnixMilli(ms)
			resume = &t
		}
	}
	backlog, err := s.deps.Service.ProjectRevocationsSince(r.Context(), s.snapshotSince(resume, now))
	if err != nil {
		s.fail(w, r, err)
		return
	}

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no") // ask nginx-style proxies not to buffer
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprint(w, "retry: 2000\n\n")
	for _, ev := range backlog {
		if writeSSE(w, ev) != nil {
			return
		}
	}
	if rc.Flush() != nil {
		return
	}

	heartbeat := time.NewTicker(sseHeartbeat)
	defer heartbeat.Stop()
	deadline := time.NewTimer(sseMaxAge)
	defer deadline.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.shutdown:
			return
		case <-deadline.C:
			return
		case ev, ok := <-events:
			if !ok {
				return // fell behind; the client reconnects and resyncs
			}
			if !ev.AppliesTo(project) {
				continue // another project's revocation
			}
			if writeSSE(w, ev) != nil || rc.Flush() != nil {
				return
			}
		case <-heartbeat.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil || rc.Flush() != nil {
				return
			}
		}
	}
}
