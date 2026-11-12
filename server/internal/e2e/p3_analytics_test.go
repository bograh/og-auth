package e2e

import (
	"context"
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

	// This week's cohort: both users, both active.
	cohorts := res["cohorts"].([]any)
	last := cohorts[len(cohorts)-1].(map[string]any)
	if len(cohorts) != 8 || last["users"] != float64(2) || len(last["active"].([]any)) != 1 || last["active"].([]any)[0] != float64(2) {
		t.Fatalf("cohorts: %v", cohorts)
	}
	if first := cohorts[0].(map[string]any); len(first["active"].([]any)) != 8 || first["users"] != float64(0) {
		t.Fatalf("oldest cohort: %v", first)
	}

	// One app's figures: a second app's sign-in isn't counted.
	other := op.expect(201, "POST", "/v1/admin/apps", map[string]any{"name": "b", "type": "native", "app_url": "https://b.example.com/"},
		inProject(slug)).json(t)["id"].(string)
	e.client().signIn(uuidOf(t, other), emailB, goodPass) // A has TOTP, so B
	e.settle()
	day := func(q string) map[string]any {
		d := admin.expect(200, "GET", "/v1/admin/analytics?days=1&"+q, nil).json(t)["days"].([]any)
		return d[len(d)-1].(map[string]any)
	}
	all, onlyOther := day(""), day("app_id="+other)
	if onlyOther["sign_ins"] != float64(1) || onlyOther["sign_ups"] != float64(0) || onlyOther["failed_sign_ins"] != float64(0) ||
		all["sign_ins"].(float64) != today["sign_ins"].(float64)+1 {
		t.Fatalf("app filter: all %v, other %v", all, onlyOther)
	}
	if mine := day("app_id=" + appID); mine["sign_ins"] != today["sign_ins"] || mine["failed_sign_ins"] != float64(1) || mine["sign_ups"] != float64(2) {
		t.Fatalf("first app: %v", mine)
	}

	// Days in a time zone: the last one is today there.
	zone := "Pacific/Kiritimati"
	loc, err := time.LoadLocation(zone)
	if err != nil {
		t.Fatal(err)
	}
	if res := admin.expect(200, "GET", "/v1/admin/analytics?days=2&tz="+zone, nil).json(t); res["tz"] != zone ||
		res["days"].([]any)[1].(map[string]any)["date"] != time.Now().In(loc).Format("2006-01-02") ||
		res["days"].([]any)[1].(map[string]any)["sign_ups"].(float64)+res["days"].([]any)[0].(map[string]any)["sign_ups"].(float64) != 2 {
		t.Fatalf("time zone: %v", res["days"])
	}
	// A refresh on a new day marks the user active that day (a session
	// last used yesterday stands in for one).
	ctx := context.Background()
	for _, stmt := range []string{
		`UPDATE sessions SET last_active_at = last_active_at - interval '1 day' WHERE user_id = (SELECT id FROM users WHERE email = $1)`,
		`DELETE FROM user_active_days WHERE user_id = (SELECT id FROM users WHERE email = $1)`,
	} {
		if _, err := e.app.Pool().Exec(ctx, stmt, emailB); err != nil {
			t.Fatal(err)
		}
	}
	b.adopt(b.expect(200, "POST", "/v1/token/refresh", map[string]any{"refresh_token": b.refresh}, noAuth()))
	e.settle()
	var active int
	if err := e.app.Pool().QueryRow(ctx, `SELECT count(*) FROM user_active_days WHERE user_id = (SELECT id FROM users WHERE email = $1)
		AND day = (now() AT TIME ZONE 'UTC')::date`, emailB).Scan(&active); err != nil || active != 1 {
		t.Fatalf("active after refresh: %d %v", active, err)
	}

	for _, q := range []string{"tz=Mars/Olympus", "tz=Local", "app_id=" + uuid.NewString()} {
		if r := admin.do("GET", "/v1/admin/analytics?"+q, nil); r.status != 422 {
			t.Fatalf("%s: %d", q, r.status)
		}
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
