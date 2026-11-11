package service

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestParseSCIMFilter(t *testing.T) {
	for _, bad := range []string{`userName eq`, `userName xx "a"`, `(userName eq "a"`, `userName eq "a" junk`, `userName eq "unterminated`,
		strings.Repeat("(", 30) + `userName eq "a"` + strings.Repeat(")", 30)} {
		if _, err := ParseSCIMFilter(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	f, err := ParseSCIMFilter(`(userName sw "a" or emails[type eq "work"].value co "x") and not (active eq false) and meta.created gt "2026-01-01T00:00:00Z"`)
	if err != nil {
		t.Fatal(err)
	}
	var args []any
	sql, err := userFilterSQL(f, "scim:x", &args)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sql, "u.email::text ILIKE $1") || !strings.Contains(sql, "NOT COALESCE") || len(args) != 3 {
		t.Fatalf("sql %s args %v", sql, args)
	}
	// Values never reach the SQL text; LIKE wildcards in them are escaped.
	f, _ = ParseSCIMFilter(`displayName co "50%_off'; drop table users"`)
	args = nil
	sql, _ = userFilterSQL(f, "scim:x", &args)
	if strings.Contains(sql, "drop") || args[0] != `%50\%\_off'; drop table users%` {
		t.Fatalf("sql %s args %v", sql, args)
	}
	if _, err := userFilterSQL(scimCmp{Attr: "password", Op: "eq", Val: "x"}, "p", &args); err == nil {
		t.Fatal("unknown attribute accepted")
	}
}

func TestMatchGroup(t *testing.T) {
	member := uuid.New()
	g := SCIMGroup{ID: uuid.New(), DisplayName: "Engineering", ExternalID: "eng", Members: []SCIMMember{{ID: member}},
		Created: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)}
	for filter, want := range map[string]bool{
		`displayName eq "engineering"`:               true,
		`displayName sw "Eng" and externalId pr`:     true,
		`members.value eq "` + member.String() + `"`: true,
		`members eq "` + uuid.NewString() + `"`:      false,
		`not (displayName co "ops")`:                 true,
		`meta.created lt "2026-01-01T00:00:00Z"`:     false,
		`displayName eq "Ops" or externalId ew "ng"`: true,
	} {
		f, err := ParseSCIMFilter(filter)
		if err != nil {
			t.Fatalf("%s: %v", filter, err)
		}
		if got, err := matchGroup(f, g); err != nil || got != want {
			t.Errorf("%s: %v %v", filter, got, err)
		}
	}
}
