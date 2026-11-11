package e2e

import (
	"testing"
	"time"

	"github.com/og-auth/og-auth/server/internal/config"
	"github.com/og-auth/og-auth/server/internal/db/dbgen"
	"github.com/og-auth/og-auth/server/internal/testutil"
)

func TestSessionsShowApproximateLocation(t *testing.T) {
	// Test clients come from 198.51.x.y.
	path := testutil.GeoDB(t, map[string][2]string{"198.51.0.0/16": {"Kumasi", "GH"}})
	e := newEnv(t, func(c *config.Config) { c.Geo.DatabasePath = path })
	appID := e.newApp("native")
	c := e.client()
	c.signIn(appID, c.register(appID), goodPass)

	sessions := c.expect(200, "GET", "/v1/me/sessions", nil).json(t)["data"].([]any)
	if len(sessions) != 1 || sessions[0].(map[string]any)["location"] != "Kumasi, GH" {
		t.Fatalf("sessions: %v", sessions)
	}

	// §9.5.2: once the retention period passes, IP and location are gone.
	n, err := dbgen.New(e.app.Pool()).ForgetSessionIPs(e.ctx(), time.Now().Add(time.Minute))
	if err != nil || n == 0 {
		t.Fatalf("forget: %d %v", n, err)
	}
	s := c.expect(200, "GET", "/v1/me/sessions", nil).json(t)["data"].([]any)[0].(map[string]any)
	if s["location"] != nil || s["ip"] != nil {
		t.Fatalf("after retention: %v", s)
	}
}

func TestSessionsWithoutGeoDatabase(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	c := e.client()
	c.signIn(appID, c.register(appID), goodPass)
	if s := c.expect(200, "GET", "/v1/me/sessions", nil).json(t)["data"].([]any)[0].(map[string]any); s["location"] != nil || s["ip"] == nil {
		t.Fatalf("session: %v", s)
	}
}
