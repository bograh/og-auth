package e2e

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	coltrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/proto"

	"github.com/og-auth/og-auth/server/internal/config"
)

var refreshShape = regexp.MustCompile(`rt_[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}`)

// collector is a fake OTLP/HTTP trace receiver keeping raw exports.
type collector struct {
	srv *httptest.Server
	mu  sync.Mutex
	raw [][]byte
}

func newCollector(t *testing.T) *collector {
	c := &collector{}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/traces" || r.Header.Get("X-Collector-Key") != "k-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body io.Reader = r.Body
		if r.Header.Get("Content-Encoding") == "gzip" {
			zr, err := gzip.NewReader(r.Body)
			if err != nil {
				w.WriteHeader(400)
				return
			}
			body = zr
		}
		raw, _ := io.ReadAll(body)
		c.mu.Lock()
		c.raw = append(c.raw, raw)
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/x-protobuf")
		out, _ := proto.Marshal(&coltrace.ExportTraceServiceResponse{})
		_, _ = w.Write(out)
	}))
	t.Cleanup(c.srv.Close)
	return c
}

// spans returns span names and every attribute value seen, plus all raw bytes.
func (c *collector) spans(t *testing.T) (names []string, values []string, all []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, raw := range c.raw {
		all = append(all, raw...)
		var req coltrace.ExportTraceServiceRequest
		if err := proto.Unmarshal(raw, &req); err != nil {
			t.Fatalf("bad export: %v", err)
		}
		for _, rs := range req.ResourceSpans {
			for _, ss := range rs.ScopeSpans {
				for _, s := range ss.Spans {
					names = append(names, s.Name)
					for _, a := range s.Attributes {
						values = append(values, a.Key+"="+a.Value.String())
					}
				}
			}
		}
	}
	return names, values, all
}

func TestTracingExportsSpansWithoutSecrets(t *testing.T) {
	col := newCollector(t)
	e := newEnv(t, func(c *config.Config) {
		c.OTel.Endpoint = col.srv.URL + "/v1/traces"
		c.OTel.Headers = "X-Collector-Key=k-123"
	})
	appID := e.newApp("native")
	c := e.client()
	email := c.register(appID)
	signed := c.signIn(appID, email, goodPass).json(t)
	c.expect(200, "GET", "/v1/me", nil)
	c.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": c.refresh}, noAuth())

	var names, values []string
	var all []byte
	waitFor(t, 15*time.Second, func() bool {
		names, values, all = col.spans(t)
		joined := strings.Join(names, "\n")
		return strings.Contains(joined, "POST /v1/signin/password") && strings.Contains(joined, "GET /v1/me")
	})
	joined := strings.Join(names, "\n")
	for _, want := range []string{"POST /v1/signin/password", "POST /v1/token/refresh"} {
		if !strings.Contains(joined, want) {
			t.Errorf("no %q span", want)
		}
	}
	vals := strings.Join(values, "\n")
	if !strings.Contains(vals, "db.query.text") && !strings.Contains(vals, "db.statement") {
		t.Errorf("no SQL spans:\n%s", vals)
	}
	if !strings.Contains(strings.ToLower(joined), "get") || !strings.Contains(vals, "redis") {
		t.Errorf("no Redis spans:\n%s", joined)
	}
	// Nothing secret, anywhere in what was exported.
	for name, secret := range map[string]string{
		"password": goodPass, "access token": signed["access_token"].(string),
		"refresh token": signed["refresh_token"].(string), "new refresh token": c.refresh,
	} {
		if secret != "" && bytes.Contains(all, []byte(secret)) {
			t.Errorf("the %s reached the trace exporter", name)
		}
	}
	if !refreshShape.MatchString(signed["refresh_token"].(string)) {
		t.Fatal("refreshShape does not match a real refresh token; the check below would be vacuous")
	}
	// Any refresh token's shape (rt_<id>.<secret>) or an Authorization header.
	if refreshShape.Match(all) || bytes.Contains(all, []byte("Bearer ")) {
		t.Error("token material reached the trace exporter")
	}
}
