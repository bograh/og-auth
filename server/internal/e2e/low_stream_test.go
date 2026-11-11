package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/og-auth/og-auth/server/internal/service"
	"github.com/og-auth/og-auth/server/internal/siem"
	"github.com/og-auth/og-auth/server/internal/testutil"
)

type captured struct {
	mu     sync.Mutex
	header []http.Header
	bodies [][]byte
}

func (c *captured) server(t *testing.T, status int) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.header, c.bodies = append(c.header, r.Header.Clone()), append(c.bodies, body)
		c.mu.Unlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (c *captured) wait(t *testing.T, match func(http.Header, []byte) bool) {
	t.Helper()
	waitFor(t, 15*time.Second, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		for i := range c.bodies {
			if match(c.header[i], c.bodies[i]) {
				return true
			}
		}
		return false
	})
}

func TestAuditStreamSplunkAndDatadog(t *testing.T) {
	e := newEnv(t, fastStream)
	admin := e.adminClient()

	var splunk, datadog captured
	sp := splunk.server(t, http.StatusOK)
	dd := datadog.server(t, http.StatusAccepted)

	if res := admin.do("POST", "/v1/admin/audit-sinks", map[string]any{"name": "Splunk", "kind": "splunk", "url": sp.URL}); res.status != 422 {
		t.Fatalf("splunk without a token: %d", res.status)
	}
	if res := admin.do("POST", "/v1/admin/audit-sinks", map[string]any{"name": "DD", "kind": "datadog", "site": "evil.example", "token": "k"}); res.status != 422 {
		t.Fatalf("unknown datadog site: %d", res.status)
	}
	created := admin.expect(201, "POST", "/v1/admin/audit-sinks", map[string]any{"name": "Splunk", "kind": "splunk", "url": sp.URL, "token": "hec-token-1", "index": "auth"}).json(t)
	t.Cleanup(func() {
		admin.do("DELETE", "/v1/admin/audit-sinks/"+created["sink"].(map[string]any)["id"].(string), nil)
	})
	// The intake URL is fixed by the site; point it at the fake directly.
	if ddSink, _, err := e.svc.AdminCreateAuditSink(e.ctx(), service.RequestMeta{}, service.Actor{Type: "system"}, service.AuditSinkInput{
		Name: "Datadog", Kind: "datadog", Datadog: siem.DatadogConfig{Site: "datadoghq.eu", URL: dd.URL}, Token: "dd-key-1"}); err != nil {
		t.Fatal(err)
	} else {
		t.Cleanup(func() { admin.do("DELETE", "/v1/admin/audit-sinks/"+ddSink.ID.String(), nil) })
	}
	e.client().register(e.newApp("native"))

	splunk.wait(t, func(h http.Header, body []byte) bool {
		if h.Get("Authorization") != "Splunk hec-token-1" {
			return false
		}
		sc := bufio.NewScanner(bytes.NewReader(body))
		for sc.Scan() {
			var item struct {
				Event      map[string]any `json:"event"`
				Time       float64        `json:"time"`
				Index      string         `json:"index"`
				Sourcetype string         `json:"sourcetype"`
			}
			if json.Unmarshal(sc.Bytes(), &item) == nil && item.Event["action"] == "user.created" && item.Time > 0 && item.Index == "auth" && item.Sourcetype == "og-auth:audit" {
				return true
			}
		}
		return false
	})
	datadog.wait(t, func(h http.Header, body []byte) bool {
		var items []struct {
			Source  string `json:"ddsource"`
			Message string `json:"message"`
		}
		if h.Get("DD-API-KEY") != "dd-key-1" || json.Unmarshal(body, &items) != nil {
			return false
		}
		for _, it := range items {
			var ev map[string]any
			if it.Source == "og-auth" && json.Unmarshal([]byte(it.Message), &ev) == nil && ev["action"] == "user.created" {
				return true
			}
		}
		return false
	})
}

// The S3 sink against a server that checks SigV4 signatures: the right
// keys land the batch, a wrong secret is refused and recorded.
func TestAuditStreamS3Signatures(t *testing.T) {
	endpoint, access, secret := testutil.SignedS3(t)
	u, _ := url.Parse(endpoint)
	mc, err := minio.New(u.Host, &minio.Options{Creds: credentials.NewStaticV4(access, secret, ""), Secure: false, Region: "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	bucket := "audit-signed"
	if err := mc.MakeBucket(ctx, bucket, minio.MakeBucketOptions{Region: "us-east-1"}); err != nil {
		t.Fatalf("make bucket: %v", err)
	}

	e := newEnv(t, fastStream)
	admin := e.adminClient()
	good := admin.expect(201, "POST", "/v1/admin/audit-sinks", map[string]any{"name": "Signed", "kind": "s3", "endpoint": endpoint, "region": "us-east-1",
		"bucket": bucket, "prefix": "og", "access_key_id": access, "secret_access_key": secret}).json(t)["sink"].(map[string]any)["id"].(string)
	bad := admin.expect(201, "POST", "/v1/admin/audit-sinks", map[string]any{"name": "Wrong", "kind": "s3", "endpoint": endpoint, "region": "us-east-1",
		"bucket": bucket, "prefix": "bad", "access_key_id": access, "secret_access_key": "not-the-secret"}).json(t)["sink"].(map[string]any)["id"].(string)
	t.Cleanup(func() {
		admin.do("DELETE", "/v1/admin/audit-sinks/"+good, nil)
		admin.do("DELETE", "/v1/admin/audit-sinks/"+bad, nil)
	})
	e.client().register(e.newApp("native"))

	waitFor(t, 30*time.Second, func() bool {
		for obj := range mc.ListObjects(ctx, bucket, minio.ListObjectsOptions{Prefix: "og/", Recursive: true}) {
			if obj.Err == nil {
				return true
			}
		}
		return false
	})
	waitFor(t, 30*time.Second, func() bool {
		for _, x := range admin.expect(200, "GET", "/v1/admin/audit-sinks", nil).json(t)["data"].([]any) {
			if m := x.(map[string]any); m["id"] == bad && m["last_error"] != nil {
				return true
			}
		}
		return false
	})
	for obj := range mc.ListObjects(ctx, bucket, minio.ListObjectsOptions{Prefix: "bad/", Recursive: true}) {
		if obj.Err == nil {
			t.Fatalf("a wrongly signed upload was stored: %s", obj.Key)
		}
	}
}
