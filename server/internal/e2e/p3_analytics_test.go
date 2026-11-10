package e2e

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestAnalytics(t *testing.T) {
	e := newEnv(t)
	op := e.operator()
	// A fresh project, so other tests' activity does not count.
	slug := projectSlug()
	newProject(t, op, slug)
	appID := op.expect(201, "POST", "/v1/admin/apps", map[string]any{"name": "a", "type": "native", "app_url": "https://a.example.com/"},
		inProject(slug)).json(t)["id"].(string)
	key := op.expect(201, "POST", "/v1/admin/api-keys", map[string]any{"name": "an", "scopes": []string{"users:read"}}, inProject(slug)).json(t)["key"].(string)
	admin := e.client()
	admin.access = key

	a, b := e.client(), e.client()
	emailA := uniqueEmail("an")
	emailB := uniqueEmail("an")
	a.registerAs(uuidOf(t, appID), emailA, 0)
	b.registerAs(uuidOf(t, appID), emailB, 0)
	a.signIn(uuidOf(t, appID), emailA, goodPass)
	a.enrollTOTP()
	b.signIn(uuidOf(t, appID), emailB, goodPass)
	if r := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": emailB, "password": "not-the-password-x1"}); r.status != 401 {
		t.Fatalf("wrong password: %d", r.status)
	}
	e.settle()

	res := admin.expect(200, "GET", "/v1/admin/analytics?days=7", nil).json(t)
	days := res["days"].([]any)
	if len(days) != 7 {
		t.Fatalf("days: %d", len(days))
	}
	today := days[len(days)-1].(map[string]any)
	if today["date"] != time.Now().UTC().Format("2006-01-02") || today["sign_ups"] != float64(2) ||
		today["sign_ins"].(float64) < 2 || today["failed_sign_ins"] != float64(1) {
		t.Fatalf("today: %v", today)
	}
	if days[0].(map[string]any)["sign_ups"] != float64(0) {
		t.Fatalf("empty days must be zero: %v", days[0])
	}
	totals := res["totals"].(map[string]any)
	if totals["users"] != float64(2) || totals["mfa_users"] != float64(1) || totals["mfa_adoption"] != 0.5 ||
		totals["active_sessions"].(float64) < 2 || totals["monthly_active_users"] != float64(2) {
		t.Fatalf("totals: %v", totals)
	}
}

func uuidOf(t *testing.T, s string) uuid.UUID {
	t.Helper()
	id, err := uuid.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
