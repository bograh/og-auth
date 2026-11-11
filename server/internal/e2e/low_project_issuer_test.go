package e2e

import (
	"encoding/json"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"
)

// verifyAt checks token against the JWKS published at issuer, as a
// resource server would, and returns its claims.
func verifyAt(t *testing.T, c *client, prefix, token string) (map[string]any, bool) {
	t.Helper()
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(c.expect(200, "GET", prefix+"/.well-known/jwks.json", nil, noAuth()).body, &set); err != nil {
		t.Fatal(err)
	}
	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.EdDSA, jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	keys := set.Key(parsed.Headers[0].KeyID)
	if len(keys) != 1 {
		return nil, false
	}
	var out map[string]any
	if err := parsed.Claims(keys[0].Key, &out); err != nil {
		return nil, false
	}
	return out, true
}

func TestProjectOwnIssuer(t *testing.T) {
	e := newEnv(t)
	op := e.operator()
	slug := projectSlug()
	project := newProject(t, op, slug)
	in := inProject(slug)
	prefix := "/p/" + slug
	base := e.svc.Config.Issuer()

	// Shared by default; the prefix doesn't exist yet.
	if v := op.expect(200, "GET", "/v1/admin/project-issuer", nil, in).json(t); v["own_issuer"] != false || v["issuer"] != base {
		t.Fatalf("default issuer: %v", v)
	}
	e.client().expect(404, "GET", prefix+"/.well-known/openid-configuration", nil)

	v := op.expect(200, "PUT", "/v1/admin/project-issuer", map[string]any{"own_issuer": true}, in).json(t)
	if v["own_issuer"] != true || v["issuer"] != base+prefix || v["jwks_url"] != base+prefix+"/.well-known/jwks.json" {
		t.Fatalf("own issuer: %v", v)
	}
	app := uuid.MustParse(op.expect(201, "POST", "/v1/admin/apps",
		map[string]any{"name": "B app", "type": "native", "app_url": "https://b.example.com/"}, in).json(t)["id"].(string))

	// Discovery under the prefix names the project's issuer.
	d := e.client().expect(200, "GET", prefix+"/.well-known/openid-configuration", nil).json(t)
	if d["issuer"] != base+prefix || d["jwks_uri"] != base+prefix+"/.well-known/jwks.json" {
		t.Fatalf("discovery: %v", d)
	}
	if root := e.client().expect(200, "GET", "/.well-known/openid-configuration", nil).json(t); root["issuer"] != base {
		t.Fatalf("root discovery: %v", root["issuer"])
	}

	// Sign up and in through the prefix, as an SDK configured with the
	// project's issuer would.
	c := e.client()
	email := uniqueEmail("issuer")
	c.expect(202, "POST", prefix+"/v1/signup", map[string]any{"app_id": app, "email": email, "password": goodPass})
	c.expect(204, "POST", prefix+"/v1/email/verify", map[string]any{"token": e.mailToken(email, "Confirm your email", 0)})
	c.adopt(c.expect(200, "POST", prefix+"/v1/signin/password", map[string]any{"app_id": app, "email": email, "password": goodPass}, noAuth()))
	token := c.access

	claims, ok := verifyAt(t, c, prefix, token)
	if !ok || claims["iss"] != base+prefix || claims["pid"] != project.String() {
		t.Fatalf("token at the project's JWKS: %v %v", ok, claims)
	}
	if _, ok := verifyAt(t, c, "", token); ok {
		t.Fatal("the shared JWKS verifies the project's token")
	}
	c.expect(200, "GET", prefix+"/v1/me", nil)
	c.expect(200, "GET", "/v1/me", nil) // the server itself trusts both

	// The prefix is the project's: other projects' apps and tokens are refused.
	other := e.client()
	otherApp := e.newApp("native")
	if res := other.do("POST", prefix+"/v1/signin/password", map[string]any{"app_id": otherApp, "email": "x@example.com", "password": goodPass}); res.status != 404 && res.status != 400 {
		t.Fatalf("another project's app through the prefix: %d %s", res.status, res.body)
	}
	other.signIn(otherApp, other.register(otherApp), goodPass)
	if res := other.do("GET", prefix+"/v1/me", nil); res.status != 401 {
		t.Fatalf("another project's token through the prefix: %d", res.status)
	}
	// Admin calls through the prefix act in the project.
	if users := op.expect(200, "GET", prefix+"/v1/admin/users", nil).json(t)["data"].([]any); len(users) != 1 {
		t.Fatalf("admin through the prefix: %v", users)
	}
	e.client().expect(404, "GET", "/p/default/.well-known/jwks.json", nil)

	// Back to the shared issuer: new tokens are shared ones; the old one
	// still works until it expires.
	op.expect(200, "PUT", "/v1/admin/project-issuer", map[string]any{"own_issuer": false}, in)
	c.expect(200, "GET", "/v1/me", nil)
	c2 := e.client()
	c2.signIn(app, email, goodPass)
	if claims, ok := verifyAt(t, c2, "", c2.access); !ok || claims["iss"] != base {
		t.Fatalf("after switching back: %v %v", ok, claims)
	}
	e.client().expect(404, "GET", prefix+"/.well-known/jwks.json", nil)
}
