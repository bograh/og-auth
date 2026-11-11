package e2e

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func rawBody(contentType, body string) reqOpt {
	return func(r *http.Request) {
		r.Body = io.NopCloser(strings.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Type", contentType)
	}
}

// waitImport polls an import until it finishes.
func waitImport(t *testing.T, c *client, id string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		imp := c.expect(200, "GET", "/v1/admin/user-imports/"+id, nil).json(t)
		if imp["status"] == "succeeded" || imp["status"] == "failed" {
			return imp
		}
		if time.Now().After(deadline) {
			t.Fatalf("import still %v: %v", imp["status"], imp)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestBackgroundCSVImport(t *testing.T) {
	e := newEnv(t)
	appID := e.newApp("native")
	admin := e.adminClient()
	tag := strings.ReplaceAll(uniqueEmail("t")[2:12], "-", "")
	bc, _ := bcrypt.GenerateFromPassword([]byte("legacy-password-1"), 4)
	existing := e.client().register(appID)
	addr := func(n int) string { return fmt.Sprintf("csv-%s-%d@example.com", tag, n) }

	csv := "Email,email_verified,display_name,password_algorithm,password_hash,public_metadata,id,status\n" +
		addr(1) + `,true,"Mensah, Kofi",bcrypt,` + string(bc) + `,"{""plan"":""pro""}",old-id,active` + "\n" +
		addr(2) + ",,,,,,,\n" +
		existing + ",true,,,,,,\n" +
		"not-an-email,,,,,,,\n" +
		addr(3) + ",maybe,,,,,,\n" +
		addr(4) + ",,,bcrypt,,,,\n" +
		addr(5) + `,,,,,"{not json",,` + "\n"
	res := admin.do("POST", "/v1/admin/user-imports", nil, rawBody("text/csv; charset=utf-8", csv))
	if res.status != 202 || !strings.HasPrefix(res.header.Get("Location"), "/v1/admin/user-imports/") {
		t.Fatalf("start: %d %s", res.status, res.body)
	}
	imp := res.json(t)
	if imp["total"] != float64(7) || imp["format"] != "csv" {
		t.Fatalf("queued: %v", imp)
	}
	imp = waitImport(t, admin, imp["id"].(string))
	if imp["status"] != "succeeded" || imp["created"] != float64(2) || imp["skipped"] != float64(1) || imp["failed"] != float64(4) || imp["processed"] != float64(7) {
		t.Fatalf("finished: %v", imp)
	}
	byIndex := map[float64]string{}
	for _, er := range imp["errors"].([]any) {
		m := er.(map[string]any)
		byIndex[m["index"].(float64)] = m["message"].(string)
	}
	for i, want := range map[float64]string{3: "Invalid email", 4: "email_verified", 5: "password_algorithm and password_hash", 6: "public_metadata"} {
		if !strings.Contains(byIndex[i], want) {
			t.Errorf("row %v: %q, want %q", i, byIndex[i], want)
		}
	}

	// The imported hash works; the quoted name and metadata came through.
	c := e.client()
	c.signIn(appID, addr(1), "legacy-password-1")
	me := c.expect(200, "GET", "/v1/me", nil).json(t)
	if me["display_name"] != "Mensah, Kofi" || me["public_metadata"].(map[string]any)["plan"] != "pro" {
		t.Fatalf("imported profile: %v", me)
	}
	// The stored rows are gone once the import is done.
	var left int
	if err := e.app.Pool().QueryRow(t.Context(), `SELECT count(*) FROM user_imports WHERE payload IS NOT NULL AND id = $1`, imp["id"]).Scan(&left); err != nil || left != 0 {
		t.Fatalf("payload kept: %d %v", left, err)
	}

	list := admin.expect(200, "GET", "/v1/admin/user-imports", nil).json(t)["data"].([]any)
	if len(list) == 0 || list[0].(map[string]any)["id"] != imp["id"] {
		t.Fatalf("list: %v", list)
	}
	e.settle()
	audit := admin.expect(200, "GET", "/v1/admin/audit-events?action=user.imported", nil)
	if !strings.Contains(string(audit.body), imp["id"].(string)) {
		t.Fatal("import not audited")
	}
}

func TestBackgroundImportValidation(t *testing.T) {
	e := newEnv(t)
	admin := e.adminClient()
	for name, tc := range map[string]struct {
		ct, body string
		status   int
	}{
		"unknown column": {"text/csv", "email,favourite_colour\na@example.com,blue\n", 422},
		"no email":       {"text/csv", "display_name\nAma\n", 422},
		"empty":          {"text/csv", "", 422},
		"header only":    {"text/csv", "email\n", 422},
		"xml":            {"application/xml", "<users/>", 415},
		"empty json":     {"application/json", `{"users":[]}`, 422},
	} {
		if res := admin.do("POST", "/v1/admin/user-imports", nil, rawBody(tc.ct, tc.body)); res.status != tc.status {
			t.Errorf("%s: %d %s", name, res.status, res.body)
		}
	}
	// JSON works too, with the synchronous import's row format.
	imp := admin.expect(202, "POST", "/v1/admin/user-imports", map[string]any{"users": []map[string]any{{"email": uniqueEmail("json-imp")}}}).json(t)
	if imp = waitImport(t, admin, imp["id"].(string)); imp["created"] != float64(1) || imp["format"] != "json" {
		t.Fatalf("json import: %v", imp)
	}
	// Viewer keys can follow imports but not start them.
	viewer := e.client()
	viewer.access = e.apiKey("users:read")
	viewer.expect(200, "GET", "/v1/admin/user-imports/"+imp["id"].(string), nil)
	if res := viewer.do("POST", "/v1/admin/user-imports", map[string]any{"users": []map[string]any{{"email": uniqueEmail("x")}}}); res.status != 403 {
		t.Fatalf("read-only key started an import: %d", res.status)
	}
	// Another project can't see it.
	admin.expect(404, "GET", "/v1/admin/user-imports/00000000-0000-7000-8000-000000000001", nil)
}
