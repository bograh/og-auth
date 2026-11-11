package e2e

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

// jwtPayload decodes a JWT's payload without verifying it.
func jwtPayload(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", token)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestClientCredentialsGrant(t *testing.T) {
	e := newEnv(t)
	admin := e.adminClient()
	cc := url.Values{"grant_type": {"client_credentials"}}

	app := admin.expect(201, "POST", "/v1/admin/apps", map[string]any{
		"name": "Billing worker", "type": "m2m", "allowed_scopes": []string{"invoices:write", "invoices:read", "invoices:read"},
	}).json(t)
	id := app["id"].(string)
	if scopes := app["allowed_scopes"].([]any); len(scopes) != 2 || scopes[0] != "invoices:read" {
		t.Fatalf("allowed scopes: %v", scopes)
	}
	// No secret yet: nothing to authenticate with.
	if status, body := e.form(t, "/oauth2/token", cc, id, ""); status != 401 || body["error"] != "invalid_client" {
		t.Fatalf("no secret: %d %v", status, body)
	}
	secret := admin.expect(200, "POST", "/v1/admin/apps/"+id+"/client-secret", nil).json(t)["client_secret"].(string)
	// No audience yet.
	if status, body := e.form(t, "/oauth2/token", cc, id, secret); status != 400 || body["error"] != "unauthorized_client" {
		t.Fatalf("no audience: %d %v", status, body)
	}
	admin.expect(200, "PATCH", "/v1/admin/apps/"+id, map[string]any{"audience": "https://api.example.com"})

	status, body := e.form(t, "/oauth2/token", cc, id, secret)
	if status != 200 || body["token_type"] != "Bearer" || body["scope"] != "invoices:read invoices:write" || body["refresh_token"] != nil {
		t.Fatalf("token: %d %v", status, body)
	}
	if exp := body["expires_in"].(float64); exp < 60 || exp > 900 {
		t.Fatalf("expires_in: %v", exp)
	}
	claims := jwtPayload(t, body["access_token"].(string))
	if claims["sub"] != id || claims["client_id"] != id || claims["aud"] != "https://api.example.com" || claims["pid"] != e.project().String() {
		t.Fatalf("claims: %v", claims)
	}
	for _, k := range []string{"sid", "amr", "auth_time", "roles"} {
		if _, ok := claims[k]; ok {
			t.Errorf("machine token carries %s", k)
		}
	}
	// It represents the client, not a user: Og-Auth's own API refuses it.
	if res := e.client().do("GET", "/v1/me", nil, withBearer(body["access_token"].(string))); res.status != 401 {
		t.Fatalf("machine token on /v1/me: %d", res.status)
	}

	// A subset of scopes; never more than allowed.
	sub := url.Values{"grant_type": {"client_credentials"}, "scope": {"invoices:read"}}
	if status, body := e.form(t, "/oauth2/token", sub, id, secret); status != 200 || body["scope"] != "invoices:read" {
		t.Fatalf("subset: %d %v", status, body)
	}
	more := url.Values{"grant_type": {"client_credentials"}, "scope": {"invoices:read users:delete"}}
	if status, body := e.form(t, "/oauth2/token", more, id, secret); status != 400 || body["error"] != "invalid_scope" {
		t.Fatalf("extra scope: %d %v", status, body)
	}
	// Client secret in the form works too; a wrong one does not.
	post := url.Values{"grant_type": {"client_credentials"}, "client_id": {id}, "client_secret": {secret}}
	if status, _ := e.form(t, "/oauth2/token", post, "", ""); status != 200 {
		t.Fatalf("client_secret_post: %d", status)
	}
	if status, body := e.form(t, "/oauth2/token", cc, id, secret+"x"); status != 401 || body["error"] != "invalid_client" {
		t.Fatalf("wrong secret: %d %v", status, body)
	}
	// Machine clients only use this grant.
	code := url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "redirect_uri": {"https://x.example"}, "code_verifier": {"y"}}
	if status, body := e.form(t, "/oauth2/token", code, id, secret); status != 400 || body["error"] != "unauthorized_client" {
		t.Fatalf("code grant for a machine: %d %v", status, body)
	}

	// Issuance is audited, under the client's own name.
	events := admin.expect(200, "GET", "/v1/admin/audit-events?action=oauth.client_credentials", nil).json(t)["data"].([]any)
	if len(events) == 0 || events[0].(map[string]any)["actor_type"] != "app" || events[0].(map[string]any)["actor_id"] != id {
		t.Fatalf("audit: %v", events)
	}

	// Only machine apps take an audience and scopes.
	spa := e.newApp("spa", spaOrigin)
	if res := admin.do("PATCH", "/v1/admin/apps/"+spa.String(), map[string]any{"audience": "https://api.example.com"}); res.status != 422 {
		t.Fatalf("audience on a spa: %d", res.status)
	}
	if res := admin.do("PATCH", "/v1/admin/apps/"+id, map[string]any{"allowed_scopes": []string{"Not A Scope"}}); res.status != 422 {
		t.Fatalf("bad scope: %d", res.status)
	}
}

func TestRelyingPartiesCannotUseClientCredentials(t *testing.T) {
	e := newEnv(t)
	o := newOIDCSetup(t, e, true)
	status, body := e.form(t, "/oauth2/token", url.Values{"grant_type": {"client_credentials"}}, o.client.String(), o.secret)
	if status != 400 || body["error"] != "unsupported_grant_type" {
		t.Fatalf("relying party: %d %v", status, body)
	}
}
