package e2e

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime/pprof"
	"sync"
	"testing"
	"time"

	"github.com/og-auth/og-auth/server/internal/config"
)

// Regression: code inside a transaction used the pool for a second
// connection (the pre_token hook lookup). Under load every connection was
// held by a transaction waiting for another one, and sign-in and refresh
// stopped. With a tiny pool, concurrent token issuance must still finish.
func TestTransactionsNeverWaitForASecondConnection(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.Database.MaxConns = 2 })
	admin := e.adminClient()
	appID := e.newApp("native")
	const n = 20
	emails := make([]string, n)
	for i := range emails {
		emails[i] = uniqueEmail("pool")
		admin.expect(201, "POST", "/v1/admin/users", map[string]any{"email": emails[i], "password": goodPass, "email_verified": true})
	}
	hook := newHookServer(t)
	hook.set(func(map[string]any) any { return map[string]any{"claims": map[string]any{"tier": "gold"}} }, 0)
	hook.secret = admin.expect(200, "PUT", "/v1/admin/hooks/pre_token", map[string]any{"url": hook.srv.URL}).json(t)["secret"].(string)
	// The default project is shared with other tests: leave no hook behind.
	t.Cleanup(func() { admin.do("DELETE", "/v1/admin/hooks/pre_token", nil) })

	statuses := make(chan int, 2*n)
	var wg sync.WaitGroup
	for _, email := range emails {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := e.client()
			res := c.do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": goodPass}, noAuth())
			statuses <- res.status
			if res.status != 200 {
				return
			}
			rt, _ := res.json(t)["refresh_token"].(string)
			statuses <- c.do("POST", "/v1/token/refresh", map[string]any{"refresh_token": rt}, noAuth()).status
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(12 * time.Second): // before the clients' own 15 s timeout
		var buf bytes.Buffer
		_ = pprof.Lookup("goroutine").WriteTo(&buf, 2)
		_ = os.WriteFile(filepath.Join(os.TempDir(), "ogauth-pool-dump.txt"), buf.Bytes(), 0o600)
		t.Fatal("sign-ins and refreshes did not finish: transactions are waiting for pool connections")
	}
	close(statuses)
	count := 0
	for st := range statuses {
		count++
		if st != 200 {
			t.Errorf("status %d", st)
		}
	}
	if count != 2*n {
		t.Fatalf("%d of %d requests succeeded", count, 2*n)
	}
}
