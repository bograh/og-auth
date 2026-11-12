package e2e

import (
	"bytes"
	"strings"
	"testing"
	"time"

	coltrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	tracev1 "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/proto"

	"github.com/og-auth/og-auth/server/internal/config"
)

// dbCalls returns the SQL each request named by span made, from the trace.
func (c *collector) dbCalls(t *testing.T, request string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var all []*tracev1.Span
	// The exporter retries a batch it timed out on (likely under a loaded
	// test run), so the same span can arrive twice: count each once.
	seen := map[string]bool{}
	for _, raw := range c.raw {
		var req coltrace.ExportTraceServiceRequest
		if err := proto.Unmarshal(raw, &req); err != nil {
			t.Fatalf("bad export: %v", err)
		}
		for _, rs := range req.ResourceSpans {
			for _, ss := range rs.ScopeSpans {
				for _, sp := range ss.Spans {
					if id := string(sp.SpanId); !seen[id] {
						seen[id] = true
						all = append(all, sp)
					}
				}
			}
		}
	}
	var trace []byte
	for _, s := range all {
		if s.Name == request {
			trace = s.TraceId // the last one
		}
	}
	var out []string
	for _, s := range all {
		if trace == nil || !bytes.Equal(s.TraceId, trace) {
			continue
		}
		for _, a := range s.Attributes {
			if a.Key == "db.query.text" || a.Key == "db.statement" {
				q := a.Value.GetStringValue()
				if i := strings.Index(q, "\n"); i > 0 {
					q = q[:i]
				}
				out = append(out, q)
			}
		}
	}
	return out
}

// TestRefreshRoundTrips keeps the refresh path's database calls in check
// (GAP-018): every one is a round trip on the hottest endpoint.
func TestRefreshRoundTrips(t *testing.T) {
	col := newCollector(t)
	e := newEnv(t, func(c *config.Config) {
		c.OTel.Endpoint = col.srv.URL + "/v1/traces"
		c.OTel.Headers = "X-Collector-Key=k-123"
	})
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)
	refresh := func() {
		c.adopt(c.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": c.refresh}, noAuth()))
	}
	refresh() // warms caches
	refresh()
	var calls []string
	waitFor(t, 15*time.Second, func() bool {
		calls = col.dbCalls(t, "POST /v1/token/refresh")
		return len(calls) > 0
	})
	time.Sleep(500 * time.Millisecond)
	calls = col.dbCalls(t, "POST /v1/token/refresh")
	t.Logf("%d database calls:\n%s", len(calls), strings.Join(calls, "\n"))
	if len(calls) > maxRefreshCalls {
		t.Fatalf("refresh made %d database calls, want at most %d", len(calls), maxRefreshCalls)
	}
}

const maxRefreshCalls = 5 // begin, GetRefreshBundle, TokenAuthorization, RotateRefreshToken, commit
