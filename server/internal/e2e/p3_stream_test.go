package e2e

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/og-auth/og-auth/server/internal/config"
	"github.com/og-auth/og-auth/server/internal/testutil"
)

// fastStream exports every second with no lag, so tests need not wait.
func fastStream(c *config.Config) {
	c.Audit.StreamInterval, c.Audit.StreamLag = time.Second, 0
}

func TestAuditStreamHTTP(t *testing.T) {
	e := newEnv(t, fastStream)
	admin := e.adminClient()
	appID := e.newApp("native")

	var mu sync.Mutex
	var lines []map[string]any
	var secret string
	badSig := 0
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Content-Type") != "application/x-ndjson" || !validSignature(r.Header.Get("Og-Auth-Signature"), secret, body) {
			badSig++
		}
		sc := bufio.NewScanner(bytes.NewReader(body))
		for sc.Scan() {
			var m map[string]any
			if json.Unmarshal(sc.Bytes(), &m) == nil {
				lines = append(lines, m)
			}
		}
	}))
	defer srv.Close()

	res := admin.expect(201, "POST", "/v1/admin/audit-sinks", map[string]any{"name": "SIEM", "kind": "http", "url": srv.URL}).json(t)
	mu.Lock()
	secret = res["secret"].(string)
	mu.Unlock()
	sinkID := res["sink"].(map[string]any)["id"].(string)

	email := e.client().register(appID)
	waitFor(t, 15*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, l := range lines {
			if l["action"] == "user.created" {
				return true
			}
		}
		return false
	})
	mu.Lock()
	if badSig != 0 {
		t.Errorf("%d batches without a valid signature", badSig)
	}
	for _, l := range lines {
		if l["id"] == nil || l["occurred_at"] == nil || l["result"] == nil {
			t.Errorf("incomplete event: %v", l)
		}
		if strings.Contains(mustString(l), "correct-horse") {
			t.Error("a password reached the SIEM")
		}
	}
	mu.Unlock()
	_ = email

	// The sink records progress and pauses on request.
	// Other tests' sinks may share the project: find this one.
	var s map[string]any
	for _, x := range admin.expect(200, "GET", "/v1/admin/audit-sinks", nil).json(t)["data"].([]any) {
		if m := x.(map[string]any); m["id"] == sinkID {
			s = m
		}
	}
	if s == nil || s["last_success_at"] == nil || s["cursor"] == nil || s["last_error"] != nil {
		t.Fatalf("sink state: %v", s)
	}
	admin.expect(200, "PATCH", "/v1/admin/audit-sinks/"+sinkID, map[string]any{"enabled": false})
	admin.expect(204, "DELETE", "/v1/admin/audit-sinks/"+sinkID, nil)

	// Only keys with audit:stream manage sinks.
	reader := e.client()
	reader.access = e.apiKey("audit:read")
	if r := reader.do("GET", "/v1/admin/audit-sinks", nil); r.status != 403 {
		t.Fatalf("audit:read listed sinks: %d", r.status)
	}
}

func TestAuditStreamS3(t *testing.T) {
	endpoint := testutil.S3(t, "audit")
	ak, sk := "AKIATEST", "test-secret-key"
	e := newEnv(t, fastStream)
	admin := e.adminClient()
	appID := e.newApp("native")

	host := strings.TrimPrefix(endpoint, "http://")
	mc, err := minio.New(host, &minio.Options{Creds: credentials.NewStaticV4(ak, sk, ""), Secure: false})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	admin.expect(201, "POST", "/v1/admin/audit-sinks", map[string]any{
		"name": "Archive", "kind": "s3", "endpoint": endpoint, "bucket": "audit", "prefix": "og-auth/prod",
		"access_key_id": ak, "secret_access_key": sk,
	})
	e.client().register(appID)

	var found bool
	waitFor(t, 20*time.Second, func() bool {
		for obj := range mc.ListObjects(ctx, "audit", minio.ListObjectsOptions{Prefix: "og-auth/prod/", Recursive: true}) {
			if obj.Err != nil || !strings.HasSuffix(obj.Key, ".jsonl.gz") {
				continue
			}
			r, err := mc.GetObject(ctx, "audit", obj.Key, minio.GetObjectOptions{})
			if err != nil {
				continue
			}
			raw, _ := io.ReadAll(r)
			_ = r.Close()
			zr, err := gzip.NewReader(bytes.NewReader(raw))
			if err != nil {
				// Some S3 servers decode Content-Encoding: gzip on the way out.
				zr = nil
			}
			var plain []byte
			if zr != nil {
				plain, _ = io.ReadAll(zr)
			} else {
				plain = raw
			}
			if bytes.Contains(plain, []byte(`"action":"user.created"`)) {
				found = true
				return true
			}
		}
		return false
	})
	if !found {
		t.Fatal("no user.created event in the bucket")
	}
}

func waitFor(t *testing.T, within time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("condition not met within %v", within)
}

func mustString(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}
