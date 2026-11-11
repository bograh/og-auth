package e2e

import (
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func onHost(host string) reqOpt { return func(r *http.Request) { r.Host = host } }

func TestProjectCustomDomain(t *testing.T) {
	e := newEnv(t)
	op := e.operator()
	slug := projectSlug()
	project := newProject(t, op, slug)
	in := inProject(slug)
	domain := "auth-" + slug + ".acme.test"

	// A domain needs the project's own issuer, and must be free.
	if res := op.do("PUT", "/v1/admin/project-issuer", map[string]any{"own_issuer": false, "custom_domain": domain}, in); res.status != 422 {
		t.Fatalf("domain without own issuer: %d", res.status)
	}
	if res := op.do("PUT", "/v1/admin/project-issuer", map[string]any{"own_issuer": true, "custom_domain": "auth.test"}, in); res.status != 422 {
		t.Fatalf("the server's own host: %d", res.status)
	}

	// Hosted pages first, then the domain: they move with it.
	op.expect(200, "PUT", "/v1/admin/project-issuer", map[string]any{"own_issuer": true}, in)
	op.expect(200, "PUT", "/v1/admin/oidc", map[string]any{"hosted": true}, in)
	app := uuid.MustParse(op.expect(201, "POST", "/v1/admin/apps",
		map[string]any{"name": "B app", "type": "native", "app_url": "https://b.example.com/"}, in).json(t)["id"].(string))
	c := e.client()
	email := uniqueEmail("domain")
	c.registerAs(app, email, 0)
	c.signIn(app, email, goodPass) // before the domain: the /p/{slug} issuer
	before := c.access

	v := op.expect(200, "PUT", "/v1/admin/project-issuer", map[string]any{"own_issuer": true, "custom_domain": strings.ToUpper(domain)}, in).json(t)
	if v["custom_domain"] != domain || v["issuer"] != "http://"+domain {
		t.Fatalf("issuer view: %v", v)
	}
	other := newProject(t, op, projectSlug())
	if res := op.do("PUT", "/v1/admin/project-issuer", map[string]any{"own_issuer": true, "custom_domain": domain}, inProject(other.String())); res.status != 422 {
		t.Fatalf("a domain taken by another project: %d", res.status)
	}
	for _, a := range op.expect(200, "GET", "/v1/admin/apps", nil, in).json(t)["data"].([]any) {
		am := a.(map[string]any)
		if u, _ := am["app_url"].(string); strings.Contains(u, "/hosted/") && !strings.HasPrefix(u, "http://"+domain+"/hosted/?app=") {
			t.Fatalf("hosted pages didn't move: %v", u)
		}
	}

	// On the domain: discovery, sign-in and the JWKS are the project's.
	d := e.client().expect(200, "GET", "/.well-known/openid-configuration", nil, onHost(domain)).json(t)
	if d["issuer"] != "http://"+domain {
		t.Fatalf("discovery on the domain: %v", d["issuer"])
	}
	c2 := e.client()
	c2.adopt(c2.expect(200, "POST", "/v1/signin/password", map[string]any{"app_id": app, "email": email, "password": goodPass}, noAuth(), onHost(domain)))
	if claims, ok := verifyAt(t, c2, "", c2.access); ok || claims != nil {
		t.Fatal("the shared JWKS verifies the project's token")
	}
	if c2.claims()["iss"] != "http://"+domain || c2.claims()["pid"] != project.String() {
		t.Fatalf("token: %v", c2.claims())
	}
	c2.expect(200, "GET", "/v1/me", nil, onHost(domain))
	// The token from before the domain keeps working.
	c.access = before
	c.expect(200, "GET", "/v1/me", nil)
	// The domain's pages may call the API with credentials.
	res := e.client().do("GET", "/v1/csrf", nil, onHost(domain), withHeader("Origin", "http://"+domain))
	if res.header.Get("Access-Control-Allow-Origin") != "http://"+domain || res.header.Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("cors on the domain: %v", res.header)
	}
	// Another project's app can't sign in on this domain.
	if res := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": e.newApp("native"), "email": email, "password": goodPass}, onHost(domain)); res.status == 200 {
		t.Fatal("another project's app signed in on the domain")
	}
}

func TestAppAppearance(t *testing.T) {
	e := newEnv(t)
	op := e.operator()
	app := e.newApp("spa", spaOrigin)
	path := "/v1/admin/apps/" + app.String() + "/appearance"
	for name, body := range map[string]map[string]any{
		"colour":  {"color_primary": "blue"},
		"locale":  {"locale": "French"},
		"logo":    {"logo_url": "javascript:alert(1)"},
		"key":     {"strings": map[string]any{"not a key": "x"}},
		"newline": {"strings": map[string]any{"signIn": "a\nb"}},
	} {
		if res := op.do("PUT", path, body); res.status != 422 {
			t.Errorf("%s: %d %s", name, res.status, res.body)
		}
	}
	want := map[string]any{"logo_url": "https://cdn.acme.example/logo.svg", "color_primary": "#1d4ed8", "locale": "fr",
		"strings": map[string]any{"signInTitle": "Connexion"}}
	op.expect(200, "PUT", path, want)
	if got := op.expect(200, "GET", path, nil).json(t); got["color_primary"] != "#1d4ed8" {
		t.Fatalf("get: %v", got)
	}
	pub := e.client().expect(200, "GET", "/v1/apps/"+app.String(), nil).json(t)["appearance"].(map[string]any)
	if pub["logo_url"] != want["logo_url"] || pub["strings"].(map[string]any)["signInTitle"] != "Connexion" {
		t.Fatalf("public appearance: %v", pub)
	}
}
