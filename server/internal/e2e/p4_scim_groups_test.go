package e2e

import (
	"net/url"
	"testing"
)

func TestSCIMGroupsDriveRoles(t *testing.T) {
	e := newEnv(t)
	s := newSSOSetup(t, e, nil)
	s.update(t, map[string]any{"org_id": s.org, "groups_attribute": "groups",
		"group_roles": []map[string]any{{"group": "Corp Admins", "role": s.admin}, {"group": "Staff", "role": s.member}}})
	token := s.op.expect(200, "POST", "/v1/admin/sso/connections/"+s.connID+"/scim-token", nil).json(t)["token"].(string)
	scim := &scimClient{t: t, e: e, token: token}

	provision := func(local, external string) string {
		t.Helper()
		st, u := scim.do("POST", "/Users", map[string]any{"userName": local + "@" + s.domain, "externalId": external, "active": true})
		if st != 201 {
			t.Fatalf("provision %s: %d %v", local, st, u)
		}
		return u["id"].(string)
	}
	ama, kofi := provision("ama", "x-ama"), provision("kofi", "x-kofi")

	// The filters IdPs use to look users up.
	for filter, want := range map[string]float64{
		`externalId eq "x-ama"`:                                   1,
		`externalId eq "nobody"`:                                  0,
		`emails[type eq "work"].value eq "kofi@` + s.domain + `"`: 1,
		`emails.value eq "ama@` + s.domain + `"`:                  1,
		`userName eq ""`:                                          0,
	} {
		if st, body := scim.do("GET", "/Users?filter="+url.QueryEscape(filter), nil); st != 200 || body["totalResults"] != want {
			t.Errorf("filter %s: %d %v", filter, st, body["totalResults"])
		}
	}
	if st, _ := scim.do("GET", "/Users?filter="+url.QueryEscape(`title eq "x"`), nil); st != 400 {
		t.Errorf("unsupported filter: %d", st)
	}

	roleOf := func(userID string) string {
		t.Helper()
		for _, m := range s.op.expect(200, "GET", "/v1/admin/orgs/"+s.org+"/members", nil).json(t)["data"].([]any) {
			if mm := m.(map[string]any); mm["user_id"] == userID {
				return mm["role"].(string)
			}
		}
		return ""
	}

	// Pushing a group with members gives them the mapped role.
	st, staff := scim.do("POST", "/Groups", map[string]any{"displayName": "Staff", "externalId": "g-staff", "members": []map[string]any{{"value": ama}}})
	if st != 201 || len(staff["members"].([]any)) != 1 {
		t.Fatalf("create group: %d %v", st, staff)
	}
	if roleOf(ama) != s.member {
		t.Fatalf("ama's role: %q", roleOf(ama))
	}
	if st, _ := scim.do("POST", "/Groups", map[string]any{"displayName": "Staff"}); st != 409 {
		t.Fatalf("duplicate group: %d", st)
	}
	_, admins := scim.do("POST", "/Groups", map[string]any{"displayName": "Corp Admins"})
	adminsID := admins["id"].(string)

	// Okta-style PATCH: add a member.
	patch := func(id string, ops ...map[string]any) map[string]any {
		t.Helper()
		st, body := scim.do("PATCH", "/Groups/"+id, map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"}, "Operations": ops})
		if st != 200 {
			t.Fatalf("patch: %d %v", st, body)
		}
		return body
	}
	patch(adminsID, map[string]any{"op": "add", "path": "members", "value": []map[string]any{{"value": kofi}, {"value": ama}}})
	if roleOf(kofi) != s.admin || roleOf(ama) != s.admin {
		t.Fatalf("after joining Corp Admins: kofi %q, ama %q", roleOf(kofi), roleOf(ama))
	}
	// Entra-style PATCH: remove one member by filter; she falls back to Staff.
	patch(adminsID, map[string]any{"op": "Remove", "path": `members[value eq "` + ama + `"]`})
	if roleOf(ama) != s.member {
		t.Fatalf("ama after leaving Corp Admins: %q", roleOf(ama))
	}
	// A rename changes which mapping applies: kofi is in no mapped group.
	patch(adminsID, map[string]any{"op": "replace", "value": map[string]any{"displayName": "Former Admins"}})
	if roleOf(kofi) != "" {
		t.Fatalf("kofi after the rename: %q", roleOf(kofi))
	}

	// Lookups by name and external ID; members can be left out.
	if st, body := scim.do("GET", "/Groups?filter="+url.QueryEscape(`displayName eq "Staff"`)+"&excludedAttributes=members", nil); st != 200 ||
		body["totalResults"] != float64(1) || body["Resources"].([]any)[0].(map[string]any)["members"] != nil {
		t.Fatalf("group filter: %d %v", st, body)
	}
	if st, body := scim.do("GET", "/Groups?filter="+url.QueryEscape(`externalId eq "g-staff"`), nil); st != 200 || body["totalResults"] != float64(1) {
		t.Fatalf("external id filter: %d %v", st, body)
	}
	// Only the connection's own users can be members: a user from another
	// domain, or no user at all, is refused.
	other := e.client()
	other.signIn(s.appID, other.register(s.appID), goodPass)
	outsider := other.expect(200, "GET", "/v1/me", nil).json(t)["id"].(string)
	if st, _ := scim.do("PATCH", "/Groups/"+staff["id"].(string), map[string]any{"Operations": []map[string]any{
		{"op": "add", "path": "members", "value": []map[string]any{{"value": outsider}}}}}); st != 400 {
		t.Fatalf("member from another domain: %d", st)
	}
	if st, _ := scim.do("PATCH", "/Groups/"+staff["id"].(string), map[string]any{"Operations": []map[string]any{
		{"op": "add", "path": "members", "value": []map[string]any{{"value": "00000000-0000-0000-0000-00000000dead"}}}}}); st != 400 {
		t.Fatalf("unknown member: %d", st)
	}

	// With SCIM groups present they win over the assertion's groups.
	b := s.signIn(t, "kofi@"+s.domain, assertion{groups: []string{"Corp Admins"}})
	if roles := orgRoles(t, b); len(roles) != 0 {
		t.Fatalf("assertion groups used despite SCIM groups: %v", roles)
	}

	// Deleting a group drops the roles it gave.
	if st, _ := scim.do("DELETE", "/Groups/"+staff["id"].(string), nil); st != 204 {
		t.Fatalf("delete: %d", st)
	}
	if roleOf(ama) != "" {
		t.Fatalf("ama after Staff was deleted: %q", roleOf(ama))
	}
	if st, _ := scim.do("GET", "/Groups/"+staff["id"].(string), nil); st != 404 {
		t.Fatalf("deleted group: %d", st)
	}
}
