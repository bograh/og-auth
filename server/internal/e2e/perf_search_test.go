package e2e

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"
)

// TestUserSearchAtScale times admin user search over a large project
// (GAP-018). It seeds OGAUTH_SCALE_USERS users (one million for the
// documented run) and is skipped unless that is set:
//
//	OGAUTH_SCALE_USERS=1000000 go test ./internal/e2e -run TestUserSearchAtScale -v -timeout 30m
//
// Each search runs 20 times, past the point where Postgres may switch a
// prepared statement to a generic plan.
func TestUserSearchAtScale(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("OGAUTH_SCALE_USERS"))
	if n <= 0 {
		t.Skip("set OGAUTH_SCALE_USERS to run")
	}
	e := newEnv(t)
	op := e.operator()
	slug := projectSlug()
	project := newProject(t, op, slug)
	in := inProject(slug)
	key := op.expect(201, "POST", "/v1/admin/api-keys", map[string]any{"name": "scale", "scopes": []string{"users:read"}}, in).json(t)["key"].(string)
	admin := e.client()
	admin.access = key

	ctx := context.Background()
	started := time.Now()
	// Users spread over a year, one in ten with a Google identity.
	if _, err := e.app.Pool().Exec(ctx, `
		INSERT INTO users (id, project_id, email, email_verified_at, status, created_at, updated_at)
		SELECT gen_random_uuid(), $1, 'user' || g || '@domain' || (g % 1000) || '.example', now(), 'active',
		       now() - (g * interval '31 seconds'), now()
		FROM generate_series(1, $2) g`, project, n); err != nil {
		t.Fatal(err)
	}
	if _, err := e.app.Pool().Exec(ctx, `
		INSERT INTO identities (id, project_id, user_id, provider, provider_subject)
		SELECT gen_random_uuid(), project_id, id, 'google', id::text FROM users
		WHERE project_id = $1 AND get_byte(uuid_send(id), 15) < 26`, project); err != nil {
		t.Fatal(err)
	}
	// And a rare one: about 400 in a million.
	if _, err := e.app.Pool().Exec(ctx, `
		INSERT INTO identities (id, project_id, user_id, provider, provider_subject)
		SELECT gen_random_uuid(), project_id, id, 'github', id::text FROM users
		WHERE project_id = $1 AND get_byte(uuid_send(id), 14) = 0 AND get_byte(uuid_send(id), 13) < 26`, project); err != nil {
		t.Fatal(err)
	}
	// Without arguments, Exec takes several statements.
	if _, err := e.app.Pool().Exec(ctx, `ANALYZE users; ANALYZE identities`); err != nil {
		t.Fatal(err)
	}
	t.Logf("seeded %d users in %s", n, time.Since(started).Round(time.Second))

	page := admin.expect(200, "GET", "/v1/admin/users?limit=50", nil).json(t)
	cursor := page["next_cursor"].(string)
	searches := []struct{ name, query string }{
		{"newest 50", "limit=50"},
		{"second page", "limit=50&cursor=" + url.QueryEscape(cursor)},
		{"email prefix, many matches", "q=user1"},
		{"email prefix, one match", "q=user" + strconv.Itoa(n/2) + "@"},
		{"no match", "q=nobody"},
		{"exact ID", "q=" + page["data"].([]any)[7].(map[string]any)["id"].(string)},
		{"provider google (10%)", "provider=google&limit=50"},
		{"provider github (0.04%)", "provider=github&limit=50"},
		{"created in one day", "created_after=" + url.QueryEscape(time.Now().AddDate(0, -6, 0).Format(time.RFC3339)) +
			"&created_before=" + url.QueryEscape(time.Now().AddDate(0, -6, 1).Format(time.RFC3339))},
	}
	for _, s := range searches {
		var times []time.Duration
		for range 20 {
			start := time.Now()
			admin.expect(200, "GET", "/v1/admin/users?"+s.query, nil)
			times = append(times, time.Since(start))
		}
		slices.Sort(times)
		t.Logf("%-28s p50 %6s  p95 %6s  max %6s", s.name, ms(times[10]), ms(times[18]), ms(times[19]))
	}
}

func ms(d time.Duration) string { return fmt.Sprintf("%.1fms", float64(d.Microseconds())/1000) }
