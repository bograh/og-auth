package e2e

import (
	"testing"

	"github.com/og-auth/og-auth/server/internal/config"
)

func TestSMSCountryAllowlist(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.SMS.AllowedPrefixes = "+233, +44" })
	appID := e.newApp("native")
	if res := e.client().do("POST", "/v1/signin/code", map[string]any{"app_id": appID, "phone": "+15550100000"}); res.status != 422 || res.code(t) != "sms_country_not_allowed" {
		t.Fatalf("number outside the allowlist: %d %s", res.status, res.body)
	}
	e.client().expect(202, "POST", "/v1/signin/code", map[string]any{"app_id": appID, "phone": "+447700900123"})
	if n := e.textsTo("+15550100000"); n != 0 {
		t.Fatalf("texted a refused number %d times", n)
	}
}
