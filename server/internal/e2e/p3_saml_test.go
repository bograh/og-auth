package e2e

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/google/uuid"
	dsig "github.com/russellhaering/goxmldsig"
)

const idpEntity = "https://idp.acme.example/saml"

// samlIDP signs SAML responses the way an identity provider would.
type samlIDP struct {
	keys dsig.X509KeyStore
	pem  string
}

func newSAMLIDP(t *testing.T) *samlIDP {
	t.Helper()
	ks := dsig.RandomKeyStoreForTest()
	_, cert, err := ks.GetKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return &samlIDP{keys: ks, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}))}
}

// assertion describes what the IdP asserts; zero values are the happy path.
type assertion struct {
	inResponseTo, audience, recipient, nameID, email string
	name                                             string   // default "Efua Owusu"
	groups                                           []string // sent as the "groups" attribute
	notOnOrAfter                                     time.Time
	unsigned                                         bool
	tamper                                           func(*etree.Element)
	signer                                           dsig.X509KeyStore
}

func (idp *samlIDP) response(t *testing.T, a assertion) string {
	t.Helper()
	now := time.Now().UTC()
	if a.notOnOrAfter.IsZero() {
		a.notOnOrAfter = now.Add(5 * time.Minute)
	}
	ts := func(t time.Time) string { return t.Format("2006-01-02T15:04:05Z") }
	if a.name == "" {
		a.name = "Efua Owusu"
	}
	groupsXML := ""
	if len(a.groups) > 0 {
		groupsXML = `<saml:Attribute Name="groups">`
		for _, g := range a.groups {
			groupsXML += "<saml:AttributeValue>" + g + "</saml:AttributeValue>"
		}
		groupsXML += "</saml:Attribute>"
	}
	raw := fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r%[1]s" Version="2.0" IssueInstant="%[2]s" Destination="%[3]s" InResponseTo="%[4]s">
<saml:Issuer>%[5]s</saml:Issuer>
<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a%[1]s" Version="2.0" IssueInstant="%[2]s">
<saml:Issuer>%[5]s</saml:Issuer>
<saml:Subject>
<saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">%[6]s</saml:NameID>
<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="%[4]s" NotOnOrAfter="%[7]s" Recipient="%[3]s"/></saml:SubjectConfirmation>
</saml:Subject>
<saml:Conditions NotBefore="%[8]s" NotOnOrAfter="%[7]s"><saml:AudienceRestriction><saml:Audience>%[9]s</saml:Audience></saml:AudienceRestriction></saml:Conditions>
<saml:AuthnStatement AuthnInstant="%[2]s" SessionIndex="s1"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>
<saml:AttributeStatement>
<saml:Attribute Name="email"><saml:AttributeValue>%[10]s</saml:AttributeValue></saml:Attribute>
<saml:Attribute Name="name"><saml:AttributeValue>%[11]s</saml:AttributeValue></saml:Attribute>%[12]s
</saml:AttributeStatement>
</saml:Assertion>
</samlp:Response>`, strings.ReplaceAll(uuid.NewString(), "-", ""), ts(now), a.recipient, a.inResponseTo, idpEntity, a.nameID,
		ts(a.notOnOrAfter), ts(now.Add(-time.Minute)), a.audience, a.email, a.name, groupsXML)
	doc := etree.NewDocument()
	if err := doc.ReadFromString(raw); err != nil {
		t.Fatal(err)
	}
	if !a.unsigned {
		signer := a.signer
		if signer == nil {
			signer = idp.keys
		}
		el := doc.Root().FindElement("./Assertion")
		// Exclusive canonicalization, as real IdPs use: the assertion is
		// signed with the namespaces it uses, wherever they are declared.
		sc := dsig.NewDefaultSigningContext(signer)
		sc.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
		signed, err := sc.SignEnveloped(el)
		if err != nil {
			t.Fatal(err)
		}
		doc.Root().RemoveChild(el)
		doc.Root().AddChild(signed)
	}
	if a.tamper != nil {
		a.tamper(doc.Root())
	}
	out, _ := doc.WriteToString()
	return base64.StdEncoding.EncodeToString([]byte(out))
}

// requestID reads the AuthnRequest ID from the HTTP-Redirect URL.
func requestID(t *testing.T, authURL string) (id, relay string) {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	deflated, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	xmlBytes, err := io.ReadAll(flate.NewReader(bytes.NewReader(deflated)))
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(xmlBytes); err != nil {
		t.Fatal(err)
	}
	return doc.Root().SelectAttrValue("ID", ""), u.Query().Get("RelayState")
}

// postACS posts a SAML response as the browser would and returns the
// Location it is sent to.
func (c *client) postACS(t *testing.T, connID, samlResponse, relay string) (int, *url.URL) {
	t.Helper()
	form := url.Values{"SAMLResponse": {samlResponse}, "RelayState": {relay}}
	req, _ := http.NewRequest("POST", c.e.srv.URL+"/saml/"+connID+"/acs", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-For", c.ip)
	res, err := c.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	loc, _ := url.Parse(res.Header.Get("Location"))
	return res.StatusCode, loc
}

func TestSAMLSingleSignOn(t *testing.T) {
	e := newEnv(t)
	op := e.operator()
	idp := newSAMLIDP(t)
	appID := e.newApp("spa", spaOrigin)
	domain := "acme-" + strings.ReplaceAll(uuid.NewString()[:8], "-", "") + ".com"

	org := op.expect(201, "POST", "/v1/admin/orgs", map[string]any{"name": "Acme", "slug": "acme-" + domain[5:13]}).json(t)
	roleKey := "member-" + domain[5:13]
	op.expect(201, "POST", "/v1/admin/roles", map[string]any{"key": roleKey, "name": "Member"})
	conn := op.expect(201, "POST", "/v1/admin/sso/connections", map[string]any{
		"name": "Acme Okta", "domains": []string{domain}, "idp_entity_id": idpEntity,
		"idp_sso_url": "https://idp.acme.example/sso", "idp_certificate": []string{idp.pem},
		"email_attribute": "email", "org_id": org["id"], "default_role": roleKey,
	}).json(t)
	connID := conn["id"].(string)
	acs, audience := conn["acs_url"].(string), conn["sp_entity_id"].(string)
	if acs != "http://auth.test/saml/"+connID+"/acs" {
		t.Fatalf("acs: %v", conn)
	}
	md := e.client().expect(200, "GET", "/saml/"+connID+"/metadata", nil)
	if !strings.Contains(string(md.body), acs) || !strings.Contains(string(md.body), audience) {
		t.Fatalf("metadata:\n%s", md.body)
	}
	// One connection per domain.
	if res := op.do("POST", "/v1/admin/sso/connections", map[string]any{"name": "dup", "domains": []string{domain}, "idp_entity_id": "x",
		"idp_sso_url": "https://x.example/sso", "idp_certificate": []string{idp.pem}}); res.status != 422 {
		t.Fatalf("duplicate domain: %d", res.status)
	}

	start := func(c *client, email string) (string, string) {
		t.Helper()
		res := c.expect(200, "POST", "/v1/sso/start", map[string]any{"app_id": appID, "email": email, "redirect_uri": "https://app.example.com/callback", "state": "st"}).json(t)
		u := res["authorization_url"].(string)
		if !strings.HasPrefix(u, "https://idp.acme.example/sso?") {
			t.Fatalf("authorization url %s", u)
		}
		return requestID(t, u)
	}
	ok := func(reqID, email string) assertion {
		return assertion{inResponseTo: reqID, audience: audience, recipient: acs, nameID: "okta|" + email, email: email}
	}

	// The happy path signs in and joins the organization.
	efua := "efua@" + domain
	b := e.browser()
	reqID, relay := start(b, efua)
	resp := idp.response(t, ok(reqID, efua))
	st, loc := b.postACS(t, connID, resp, relay)
	if st != http.StatusSeeOther || loc.Query().Get("og_action") != "signed_in" || loc.Query().Get("state") != "st" {
		t.Fatalf("acs: %d %v\n%s", st, loc, grepLogs(e.logs.String(), "saml"))
	}
	b.csrf = b.expect(200, "GET", "/v1/csrf", nil).json(t)["csrf_token"].(string)
	b.adopt(b.expect(200, "POST", "/v1/token/refresh", nil, noAuth()))
	me := b.expect(200, "GET", "/v1/me", nil).json(t)
	if me["email"] != efua || me["email_verified"] != true || me["display_name"] != "Efua Owusu" {
		t.Fatalf("me: %v", me)
	}
	orgs := b.expect(200, "GET", "/v1/me/organizations", nil).json(t)["data"].([]any)
	if len(orgs) != 1 || orgs[0].(map[string]any)["role"] != roleKey {
		t.Fatalf("sso membership: %v", orgs)
	}
	// The same response cannot be used twice.
	if st, _ := e.browser().postACS(t, connID, resp, relay); st != 400 {
		t.Fatalf("replay: %d", st)
	}

	// Every forgery is refused, and the browser goes back with og_error.
	other := newSAMLIDP(t)
	cases := map[string]func(reqID string) assertion{
		"email outside the connection's domains": func(r string) assertion { a := ok(r, "ceo@victim.example"); return a },
		"unsigned":                               func(r string) assertion { a := ok(r, efua); a.unsigned = true; return a },
		"signed by another key":                  func(r string) assertion { a := ok(r, efua); a.signer = other.keys; return a },
		"answers another request":                func(_ string) assertion { return ok("_someone-elses-request", efua) },
		"expired":                                func(r string) assertion { a := ok(r, efua); a.notOnOrAfter = time.Now().Add(-time.Minute); return a },
		"for another audience":                   func(r string) assertion { a := ok(r, efua); a.audience = "https://other-sp.example"; return a },
		"tampered after signing": func(r string) assertion {
			a := ok(r, efua)
			a.tamper = func(root *etree.Element) {
				root.FindElement("./Assertion/AttributeStatement/Attribute/AttributeValue").SetText("admin@" + domain)
			}
			return a
		},
	}
	for name, mk := range cases {
		c := e.browser()
		reqID, relay := start(c, efua)
		st, loc := c.postACS(t, connID, idp.response(t, mk(reqID)), relay)
		if st != http.StatusSeeOther || loc.Query().Get("og_error") == "" || loc.Query().Get("og_action") != "" {
			t.Errorf("%s: %d %v", name, st, loc)
		}
		if _, ok := c.cookies()["og_rt"]; ok {
			t.Errorf("%s: a session cookie was set", name)
		}
	}

	// An unverified account registered with the address loses its password
	// when the IdP vouches for the address (account pre-hijacking).
	squatted := "kwame@" + domain
	e.client().expect(202, "POST", "/v1/signup", map[string]any{"app_id": appID, "email": squatted, "password": goodPass})
	c := e.browser()
	reqID, relay = start(c, squatted)
	if st, loc := c.postACS(t, connID, idp.response(t, ok(reqID, squatted)), relay); loc.Query().Get("og_action") != "signed_in" {
		t.Fatalf("sso to an unverified account: %d %v", st, loc)
	}
	if res := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": squatted, "password": goodPass}); res.status == 200 {
		t.Fatal("the squatter's password still works")
	}

	// Unknown domains and other projects' connections are not found.
	if res := e.browser().do("POST", "/v1/sso/start", map[string]any{"app_id": appID, "email": "x@unknown-domain.example", "redirect_uri": "https://app.example.com/callback"}); res.status != 404 {
		t.Fatalf("unknown domain: %d", res.status)
	}
	slug := projectSlug()
	newProject(t, op, slug)
	appB := op.expect(201, "POST", "/v1/admin/apps", map[string]any{"name": "B", "type": "spa", "redirect_uris": []string{"https://b.example.com/cb"}},
		inProject(slug)).json(t)["id"]
	if res := e.browser().do("POST", "/v1/sso/start", map[string]any{"app_id": appB, "connection_id": connID, "redirect_uri": "https://b.example.com/cb"}); res.status != 404 {
		t.Fatalf("another project's connection: %d", res.status)
	}
}

func grepLogs(logs, word string) string {
	var out []string
	for _, l := range strings.Split(logs, "\n") {
		if strings.Contains(l, word) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
