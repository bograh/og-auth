package db_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// projectTables have a project_id column with a DEFAULT of the default
// project (migration 00012). The default exists only so the previous release
// keeps working during a rolling upgrade; current code must always say which
// project a row belongs to, or the row silently lands in the default one.
var projectTables = []string{
	"users", "apps", "oauth_providers", "api_keys", "organizations", "roles", "permissions",
	"webhook_endpoints", "outbox_events", "email_templates", "role_permissions", "user_roles",
	"memberships", "org_invitations", "sessions", "identities", "verification_tokens", "oauth_consents",
	"saml_connections", "saml_connection_domains", "project_hooks", "audit_sinks", "scim_groups", "scim_group_members",
}

var insertRE = regexp.MustCompile(`(?is)INSERT\s+INTO\s+([a-z_]+)\s*\(([^)]*)\)`)

func TestEveryInsertNamesItsProject(t *testing.T) {
	files, err := filepath.Glob("queries/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatalf("no query files: %v", err)
	}
	checked := 0
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range insertRE.FindAllStringSubmatch(string(src), -1) {
			table, cols := strings.ToLower(m[1]), strings.ToLower(m[2])
			if !contains(projectTables, table) {
				continue
			}
			checked++
			if !regexp.MustCompile(`\bproject_id\b`).MatchString(cols) {
				t.Errorf("%s: INSERT INTO %s does not set project_id", filepath.Base(f), table)
			}
		}
	}
	if checked < 15 {
		t.Fatalf("only %d inserts checked; has the query layout changed?", checked)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
