package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"
)

// doH is scimClient.do with request headers, also returning the response's.
func (c *scimClient) doH(method, path string, body any, headers map[string]string) (int, map[string]any, http.Header) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, c.e.srv.URL+"/scim/v2"+path, rd)
	req.Header.Set("Content-Type", "application/scim+json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return res.StatusCode, m, res.Header
}

func names(t *testing.T, list map[string]any, field string) []string {
	t.Helper()
	var out []string
	res, _ := list["Resources"].([]any)
	for _, r := range res {
		out = append(out, r.(map[string]any)[field].(string))
	}
	return out
}

func TestSCIMFiltersSortingETagsAndBulk(t *testing.T) {
	e := newEnv(t)
	s := newSSOSetup(t, e, nil)
	token := s.op.expect(200, "POST", "/v1/admin/sso/connections/"+s.connID+"/scim-token", nil).json(t)["token"].(string)
	scim := &scimClient{t: t, e: e, token: token}
	for _, u := range []struct{ local, name, ext string }{{"ama", "Ama Owusu", "e1"}, {"kofi", "Kofi Mensah", "e2"}, {"abena", "Abena Boateng", "e3"}} {
		if st, body := scim.do("POST", "/Users", map[string]any{"userName": u.local + "@" + s.domain, "displayName": u.name, "externalId": u.ext}); st != 201 {
			t.Fatalf("create %s: %d %v", u.local, st, body)
		}
	}
	list := func(q url.Values) (int, map[string]any) {
		return scim.do("GET", "/Users?"+q.Encode(), nil)
	}

	// Filters: operators, logic, grouping.
	for filter, want := range map[string]int{
		`userName sw "a"`:                                    2,
		`displayName co "mensah"`:                            1,
		`userName sw "a" and not (displayName co "Boateng")`: 1,
		`externalId eq "e3" or externalId eq "e2"`:           2,
		`displayName pr`:                                     3,
		`meta.created gt "2000-01-01T00:00:00Z"`:             3,
		`active eq true`:                                     3,
		`emails[type eq "work"].value ew "` + s.domain + `"`: 3,
	} {
		st, body := list(url.Values{"filter": {filter}})
		if st != 200 || body["totalResults"] != float64(want) {
			t.Errorf("%s: %d %v", filter, st, body["totalResults"])
		}
	}
	if st, body := list(url.Values{"filter": {`password eq "x"`}}); st != 400 || body["scimType"] != "invalidFilter" {
		t.Fatalf("unknown attribute: %d %v", st, body)
	}

	// Sorting, and paging the sorted list.
	_, body := list(url.Values{"sortBy": {"displayName"}, "sortOrder": {"descending"}})
	if got := names(t, body, "displayName"); len(got) != 3 || got[0] != "Kofi Mensah" || got[2] != "Abena Boateng" {
		t.Fatalf("sorted: %v", got)
	}
	_, body = list(url.Values{"sortBy": {"userName"}, "startIndex": {"2"}, "count": {"1"}})
	if got := names(t, body, "userName"); len(got) != 1 || got[0] != "ama@"+s.domain || body["totalResults"] != float64(3) {
		t.Fatalf("page 2: %v", body)
	}
	if st, _ := list(url.Values{"sortBy": {"password"}}); st != 400 {
		t.Fatalf("bad sortBy: %d", st)
	}

	// ETags: a stale version is refused, a fresh one accepted.
	_, body = list(url.Values{"filter": {`externalId eq "e1"`}})
	ama := body["Resources"].([]any)[0].(map[string]any)
	id := ama["id"].(string)
	st, got, hdr := scim.doH("GET", "/Users/"+id, nil, nil)
	version := hdr.Get("ETag")
	if st != 200 || version == "" || got["meta"].(map[string]any)["version"] != version {
		t.Fatalf("etag: %d %q %v", st, version, got["meta"])
	}
	if st, _, _ := scim.doH("GET", "/Users/"+id, nil, map[string]string{"If-None-Match": version}); st != 304 {
		t.Fatalf("If-None-Match: %d", st)
	}
	patch := map[string]any{"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{"op": "replace", "path": "displayName", "value": "Ama O."}}}
	if st, _, hdr := scim.doH("PATCH", "/Users/"+id, patch, map[string]string{"If-Match": version}); st != 200 || hdr.Get("ETag") == version {
		t.Fatalf("patch with the current version: %d", st)
	}
	if st, body, _ := scim.doH("PATCH", "/Users/"+id, patch, map[string]string{"If-Match": version}); st != 412 {
		t.Fatalf("patch with a stale version: %d %v", st, body)
	}
	if st, _, _ := scim.doH("DELETE", "/Users/"+id, nil, map[string]string{"If-Match": version}); st != 412 {
		t.Fatalf("delete with a stale version: %d", st)
	}

	// Bulk: create a user and a group that refers to it, in one request.
	st, bulk := scim.do("POST", "/Bulk", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:BulkRequest"},
		"Operations": []map[string]any{
			{"method": "POST", "path": "/Users", "bulkId": "u1", "data": map[string]any{"userName": "yaw@" + s.domain}},
			{"method": "POST", "path": "/Groups", "bulkId": "g1", "data": map[string]any{"displayName": "Ops", "members": []map[string]any{{"value": "bulkId:u1"}}}},
			{"method": "PATCH", "path": "/Groups/bulkId:g1", "data": map[string]any{"Operations": []map[string]any{{"op": "replace", "path": "displayName", "value": "Operations"}}}},
			{"method": "POST", "path": "/Users", "data": map[string]any{"userName": "outsider@other.example"}},
			{"method": "DELETE", "path": "/Users/bulkId:nope"},
		},
	})
	ops, _ := bulk["Operations"].([]any)
	if st != 200 || len(ops) != 5 {
		t.Fatalf("bulk: %d %v", st, bulk)
	}
	statuses := []string{}
	for _, o := range ops {
		statuses = append(statuses, o.(map[string]any)["status"].(string))
	}
	if statuses[0] != "201" || statuses[1] != "201" || statuses[2] != "200" || statuses[3] == "201" || statuses[4] != "409" {
		t.Fatalf("bulk statuses: %v\n%v", statuses, bulk)
	}
	_, groups := scim.do("GET", "/Groups?"+url.Values{"filter": {`displayName eq "Operations"`}}.Encode(), nil)
	g := groups["Resources"].([]any)[0].(map[string]any)
	if members := g["members"].([]any); len(members) != 1 || members[0].(map[string]any)["display"] != "yaw@"+s.domain {
		t.Fatalf("bulk-created group: %v", g)
	}
	// failOnErrors stops early.
	_, bulk = scim.do("POST", "/Bulk", map[string]any{"failOnErrors": 1, "Operations": []map[string]any{
		{"method": "DELETE", "path": "/Users/00000000-0000-0000-0000-000000000000"},
		{"method": "POST", "path": "/Users", "data": map[string]any{"userName": "late@" + s.domain}},
	}})
	if ops := bulk["Operations"].([]any); len(ops) != 1 {
		t.Fatalf("failOnErrors: %v", bulk)
	}
	_, cfg := scim.do("GET", "/ServiceProviderConfig", nil)
	if cfg["bulk"].(map[string]any)["supported"] != true || cfg["etag"].(map[string]any)["supported"] != true || cfg["sort"].(map[string]any)["supported"] != true {
		t.Fatalf("config: %v", cfg)
	}
}
