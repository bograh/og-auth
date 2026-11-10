package e2e

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
)

type scimClient struct {
	t     *testing.T
	e     *env
	token string
}

func (c *scimClient) do(method, path string, body any) (int, map[string]any) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, c.e.srv.URL+"/scim/v2"+path, rd)
	req.Header.Set("Content-Type", "application/scim+json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("X-Forwarded-For", "203.0.113.77")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	if res.StatusCode != 204 && !strings.HasPrefix(res.Header.Get("Content-Type"), "application/scim+json") {
		c.t.Errorf("%s %s: content type %q", method, path, res.Header.Get("Content-Type"))
	}
	return res.StatusCode, m
}

func TestSCIMProvisioning(t *testing.T) {
	e := newEnv(t)
	op := e.operator()
	appID := e.newApp("native")
	domain := "corp-" + strings.ReplaceAll(uuid.NewString()[:8], "-", "") + ".com"
	conn := op.expect(201, "POST", "/v1/admin/sso/connections", map[string]any{
		"name": "Corp Entra", "domains": []string{domain}, "idp_entity_id": "https://sts.corp.example/",
		"idp_sso_url": "https://login.corp.example/saml", "idp_certificate": []string{newSAMLIDP(t).pem},
	}).json(t)
	connID := conn["id"].(string)
	if conn["scim_enabled"] != false {
		t.Fatalf("scim on before a token: %v", conn)
	}
	issued := op.expect(200, "POST", "/v1/admin/sso/connections/"+connID+"/scim-token", nil).json(t)
	if issued["base_url"] != "http://auth.test/scim/v2" || !strings.HasPrefix(issued["token"].(string), "scim_") {
		t.Fatalf("token: %v", issued)
	}
	scim := &scimClient{t: t, e: e, token: issued["token"].(string)}

	// Authentication and discovery.
	bad := &scimClient{t: t, e: e, token: "scim_wrong"}
	if st, body := bad.do("GET", "/Users", nil); st != 401 || body["status"] != "401" {
		t.Fatalf("bad token: %d %v", st, body)
	}
	if st, body := scim.do("GET", "/ServiceProviderConfig", nil); st != 200 || body["patch"].(map[string]any)["supported"] != true {
		t.Fatalf("service provider config: %d %v", st, body)
	}

	// Provisioning, within the connection's domains only.
	ama := "ama@" + domain
	st, created := scim.do("POST", "/Users", map[string]any{
		"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": ama, "externalId": "00u1",
		"name": map[string]any{"givenName": "Ama", "familyName": "Boateng"}, "active": true,
	})
	if st != 201 || created["userName"] != ama || created["externalId"] != "00u1" || created["displayName"] != "Ama Boateng" {
		t.Fatalf("create: %d %v", st, created)
	}
	id := created["id"].(string)
	if st, _ := scim.do("POST", "/Users", map[string]any{"userName": ama}); st != 409 {
		t.Fatalf("duplicate: %d", st)
	}
	if st, body := scim.do("POST", "/Users", map[string]any{"userName": "x@elsewhere.example"}); st != 400 || body["scimType"] != "invalidValue" {
		t.Fatalf("outside the domains: %d %v", st, body)
	}
	st, list := scim.do("GET", "/Users?filter="+url.QueryEscape(`userName eq "`+ama+`"`), nil)
	if st != 200 || list["totalResults"] != float64(1) {
		t.Fatalf("filter: %d %v", st, list)
	}
	if st, _ := scim.do("GET", "/Users?filter="+url.QueryEscape(`title eq "x"`), nil); st != 400 {
		t.Fatalf("unsupported filter: %d", st)
	}

	// Users outside the domains are invisible.
	outsider := e.client()
	outsiderEmail := outsider.register(appID)
	outsider.signIn(appID, outsiderEmail, goodPass)
	outsiderID := outsider.expect(200, "GET", "/v1/me", nil).json(t)["id"].(string)
	if st, _ := scim.do("GET", "/Users/"+outsiderID, nil); st != 404 {
		t.Fatalf("outsider visible: %d", st)
	}
	if st, _ := scim.do("PATCH", "/Users/"+outsiderID, map[string]any{"Operations": []any{map[string]any{"op": "replace", "path": "active", "value": false}}}); st != 404 {
		t.Fatalf("outsider deactivated: %d", st)
	}
	outsider.expect(200, "GET", "/v1/me", nil)

	// The provisioned user signs in (no password: a magic link).
	user := e.client()
	user.expect(202, "POST", "/v1/signin/magic-link", map[string]any{"app_id": appID, "email": ama})
	user.adopt(user.expect(200, "POST", "/v1/signin/magic-link/verify", map[string]any{"app_id": appID, "token": e.mailToken(ama, "sign-in link", 0)}))
	if me := user.expect(200, "GET", "/v1/me", nil).json(t); me["display_name"] != "Ama Boateng" || me["email_verified"] != true {
		t.Fatalf("provisioned user: %v", me)
	}

	// Deactivation (Okta's PATCH style) signs her out at once.
	st, patched := scim.do("PATCH", "/Users/"+id, map[string]any{
		"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []any{map[string]any{"op": "replace", "value": map[string]any{"active": false}}},
	})
	if st != 200 || patched["active"] != false {
		t.Fatalf("deactivate: %d %v", st, patched)
	}
	user.expect(401, "GET", "/v1/me", nil)
	// Entra ID's style, with a string boolean, reactivates.
	if st, p := scim.do("PATCH", "/Users/"+id, map[string]any{"Operations": []any{
		map[string]any{"op": "Replace", "path": "active", "value": "True"},
		map[string]any{"op": "Add", "path": "title", "value": "Engineer"}, // ignored, not refused
	}}); st != 200 || p["active"] != true {
		t.Fatalf("reactivate: %d %v", st, p)
	}

	// PUT replaces the managed attributes.
	if st, r := scim.do("PUT", "/Users/"+id, map[string]any{"userName": ama, "displayName": "Ama B.", "externalId": "00u1", "active": true}); st != 200 || r["displayName"] != "Ama B." {
		t.Fatalf("replace: %d %v", st, r)
	}

	// Delete, then the token stops working once SCIM is turned off.
	if st, _ := scim.do("DELETE", "/Users/"+id, nil); st != 204 {
		t.Fatalf("delete: %d", st)
	}
	if st, _ := scim.do("GET", "/Users/"+id, nil); st != 404 {
		t.Fatalf("deleted user still there: %d", st)
	}
	op.expect(204, "DELETE", "/v1/admin/sso/connections/"+connID+"/scim-token", nil)
	if st, _ := scim.do("GET", "/Users", nil); st != 401 {
		t.Fatalf("token after disabling SCIM: %d", st)
	}
}
