package e2e

import (
	"io"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/og-auth/og-auth/server/internal/metrics"
)

func scrape(t *testing.T) string {
	t.Helper()
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	b, _ := io.ReadAll(rec.Result().Body)
	return string(b)
}

func value(t *testing.T, body, series string) float64 {
	t.Helper()
	m := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(series) + ` ([0-9.e+]+)$`).FindStringSubmatch(body)
	if m == nil {
		return 0
	}
	v, _ := strconv.ParseFloat(m[1], 64)
	return v
}

func TestMetrics(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	before := scrape(t)

	c := e.client()
	email := c.register(appID)
	c.signIn(appID, email, goodPass)
	e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": "wrong-password-1"})
	stolen := c.refresh
	c.adopt(c.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": stolen}, noAuth()))
	e.advance(time.Minute)
	e.client().do("POST", "/v1/token/refresh", map[string]any{"refresh_token": stolen}) // reuse

	after := scrape(t)
	for series, minDelta := range map[string]float64{
		`ogauth_sign_ins_total{method="password",result="success"}`:                 1,
		`ogauth_sign_ins_total{method="password",result="failure"}`:                 1,
		`ogauth_token_refreshes_total{result="success"}`:                            1,
		`ogauth_refresh_token_reuse_total`:                                          1,
		`ogauth_revocations_total{reason="token_reuse"}`:                            1,
		`ogauth_http_requests_total{method="POST",route="/v1/signup",status="202"}`: 1,
	} {
		if d := value(t, after, series) - value(t, before, series); d < minDelta {
			t.Errorf("%s grew by %v, want at least %v", series, d, minDelta)
		}
	}
	// Labels carry route patterns, never raw paths or tokens.
	if strings.Contains(after, stolen) || strings.Contains(after, email) || regexp.MustCompile(`route="/v1/me/sessions/[0-9a-f-]{36}"`).MatchString(after) {
		t.Fatal("metrics contain request-specific data")
	}
}
