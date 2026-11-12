package e2e

import (
	"context"
	"testing"

	"github.com/og-auth/og-auth/server/internal/service"
)

func TestOperatorsLimitedToProjects(t *testing.T) {
	e := newEnv(t)
	owner := e.operator()
	ownerID := owner.expect(200, "GET", "/v1/me", nil).json(t)["id"].(string)
	slugB, slugC := projectSlug(), projectSlug()
	projectB := newProject(t, owner, slugB)
	newProject(t, owner, slugC)

	// An agency staff member: an admin, limited to project B.
	email := uniqueEmail("agency")
	if _, err := e.svc.CreateAdmin(context.Background(), email, goodPass); err != nil {
		t.Fatal(err)
	}
	agency := e.client()
	agency.signIn(service.DashboardAppID, email, goodPass)
	agency.enrollTOTP()
	agencyID := agency.expect(200, "GET", "/v1/me", nil).json(t)["id"].(string)
	owner.expect(204, "PUT", "/v1/admin/operators/"+agencyID, map[string]any{"role": "admin"})

	if res := owner.do("PUT", "/v1/admin/operators/"+ownerID+"/projects", map[string]any{"projects": []string{slugB}}); res.status != 409 {
		t.Fatalf("limiting an owner: %d", res.status)
	}
	if res := owner.do("PUT", "/v1/admin/operators/"+agencyID+"/projects", map[string]any{"projects": []string{"no-such-project"}}); res.status != 422 {
		t.Fatalf("unknown project: %d", res.status)
	}
	owner.expect(204, "PUT", "/v1/admin/operators/"+agencyID+"/projects", map[string]any{"projects": []string{slugB}})
	for _, op := range owner.expect(200, "GET", "/v1/admin/operators", nil).json(t)["data"].([]any) {
		if o := op.(map[string]any); o["user_id"] == agencyID {
			if ps := o["projects"].([]any); len(ps) != 1 || ps[0] != projectB.String() {
				t.Fatalf("operator projects: %v", o)
			}
		}
	}

	// Within B, the role applies as usual; B is their default project.
	if ps := agency.expect(200, "GET", "/v1/admin/projects", nil).json(t)["data"].([]any); len(ps) != 1 || ps[0].(map[string]any)["slug"] != slugB {
		t.Fatalf("projects visible: %v", ps)
	}
	agency.expect(201, "POST", "/v1/admin/apps", map[string]any{"name": "B shop", "type": "spa"})
	agency.expect(200, "GET", "/v1/admin/users", nil, inProject(slugB))

	// Everywhere else, and everything deployment-wide, is refused.
	for name, res := range map[string]response{
		"another project":      agency.do("GET", "/v1/admin/users", nil, inProject(slugC)),
		"the default project":  agency.do("GET", "/v1/admin/users", nil, inProject("default")),
		"creating projects":    agency.do("POST", "/v1/admin/projects", map[string]any{"slug": projectSlug(), "name": "X"}),
		"listing operators":    agency.do("GET", "/v1/admin/operators", nil),
		"lifting their limit":  agency.do("PUT", "/v1/admin/operators/"+agencyID+"/projects", map[string]any{"projects": nil}),
		"deployment audit log": agency.do("GET", "/v1/admin/audit-events?instance=true", nil),
		"instance kill switch": agency.do("POST", "/v1/admin/sessions/revoke", map[string]any{"instance": true}),
	} {
		if res.status != 403 {
			t.Errorf("%s: %d %s", name, res.status, res.body)
		}
	}

	// Deleting their last project leaves them with no access, not all access.
	owner.expect(204, "DELETE", "/v1/admin/projects/"+projectB.String(), nil)
	if res := agency.do("GET", "/v1/admin/users", nil); res.status != 403 {
		t.Fatalf("after their project was deleted: %d", res.status)
	}
	if res := agency.do("GET", "/v1/admin/projects", nil); res.status != 403 {
		t.Fatalf("projects listed after deletion: %d %s", res.status, res.body)
	}

	// Lifting the limit restores every project.
	owner.expect(204, "PUT", "/v1/admin/operators/"+agencyID+"/projects", map[string]any{"projects": nil})
	agency.expect(200, "GET", "/v1/admin/users", nil, inProject(slugC))
}
