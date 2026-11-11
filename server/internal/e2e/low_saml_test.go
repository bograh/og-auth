package e2e

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/google/uuid"
	dsig "github.com/russellhaering/goxmldsig"
)

// encryptAssertion replaces the response's assertion with an
// EncryptedAssertion for spCertPEM (AES-256-GCM, key wrapped with
// RSA-OAEP), as an IdP does when the SP asks for encryption.
func encryptAssertion(t *testing.T, responseB64, spCertPEM string) string {
	t.Helper()
	raw, _ := base64.StdEncoding.DecodeString(responseB64)
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		t.Fatal(err)
	}
	a := doc.Root().FindElement("./Assertion")
	plain := etree.NewDocument()
	plain.SetRoot(a.Copy())
	plainBytes, _ := plain.WriteToBytes()

	block, _ := pem.Decode([]byte(spCertPEM))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	c, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(c)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	data := gcm.Seal(nonce, nonce, plainBytes, nil)                                                     // nonce, then ciphertext and tag
	wrapped, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, cert.PublicKey.(*rsa.PublicKey), key, nil) // SHA-1 OAEP (mgf1p): the XML encryption default IdPs use
	if err != nil {
		t.Fatal(err)
	}
	enc := etree.NewDocument()
	err = enc.ReadFromString(fmt.Sprintf(`<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="http://www.w3.org/2001/04/xmlenc#Element">
<xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/>
<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/>
<xenc:CipherData><xenc:CipherValue>%s</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>
<xenc:CipherData><xenc:CipherValue>%s</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:EncryptedAssertion>`,
		base64.StdEncoding.EncodeToString(wrapped), base64.StdEncoding.EncodeToString(data)))
	if err != nil {
		t.Fatal(err)
	}
	doc.Root().RemoveChild(a)
	doc.Root().AddChild(enc.Root())
	out, _ := doc.WriteToString()
	return base64.StdEncoding.EncodeToString([]byte(out))
}

func TestSAMLKeysAndCertificates(t *testing.T) {
	e := newEnv(t)
	s := newSSOSetup(t, e, nil)
	conn := s.op.expect(200, "GET", "/v1/admin/sso/connections/"+s.connID, nil).json(t)
	block, _ := pem.Decode([]byte(s.idp.pem))
	sum := sha256.Sum256(block.Bytes)
	want := strings.ToUpper(hex.EncodeToString(sum[:2])) // first two bytes, e.g. "AB12"
	fps := conn["idp_certificate_fingerprints"].([]any)
	if len(fps) != 1 || strings.ReplaceAll(fps[0].(string), ":", "")[:4] != want {
		t.Fatalf("fingerprints: %v", fps)
	}
	spCert, _ := conn["sp_certificate"].(string)
	if !strings.HasPrefix(spCert, "-----BEGIN CERTIFICATE-----") {
		t.Fatalf("sp certificate: %v", conn["sp_certificate"])
	}

	// Editing without certificates keeps them.
	delete(s.input, "idp_certificate")
	if again := s.update(t, map[string]any{"name": "Renamed"}); again["idp_certificate_fingerprints"].([]any)[0] != fps[0] || again["sp_certificate"] != spCert {
		t.Fatalf("after edit: %v", again)
	}

	// Signed AuthnRequests: the metadata says so, and the URL carries the
	// signature, made with the SP key the metadata publishes.
	s.update(t, map[string]any{"sign_requests": true})
	md := string(e.client().expect(200, "GET", "/saml/"+s.connID+"/metadata", nil).body)
	for _, part := range []string{`AuthnRequestsSigned="true"`, `use="signing"`, `use="encryption"`, "SingleLogoutService", "/slo"} {
		if !strings.Contains(md, part) {
			t.Errorf("metadata lacks %s", part)
		}
	}
	res := s.e.browser().expect(200, "POST", "/v1/sso/start", map[string]any{"app_id": s.appID, "email": "x@" + s.domain, "redirect_uri": "https://app.example.com/callback"}).json(t)
	u, _ := url.Parse(res["authorization_url"].(string))
	q := u.Query()
	if q.Get("SigAlg") == "" || q.Get("Signature") == "" {
		t.Fatalf("unsigned request: %s", u)
	}
	signed := "SAMLRequest=" + url.QueryEscape(q.Get("SAMLRequest")) + "&RelayState=" + url.QueryEscape(q.Get("RelayState")) + "&SigAlg=" + url.QueryEscape(q.Get("SigAlg"))
	sig, _ := base64.StdEncoding.DecodeString(q.Get("Signature"))
	spBlock, _ := pem.Decode([]byte(spCert))
	sp, _ := x509.ParseCertificate(spBlock.Bytes)
	digest := sha256.Sum256([]byte(signed))
	if err := rsa.VerifyPKCS1v15(sp.PublicKey.(*rsa.PublicKey), crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("request signature: %v (%s)", err, q.Get("SigAlg"))
	}

	// Encrypted assertions decrypt with the SP key.
	email := "enc@" + s.domain
	b := s.e.browser()
	start := b.expect(200, "POST", "/v1/sso/start", map[string]any{"app_id": s.appID, "email": email, "redirect_uri": "https://app.example.com/callback"}).json(t)
	reqID, relay := requestID(t, start["authorization_url"].(string))
	resp := s.idp.response(t, assertion{inResponseTo: reqID, audience: s.audience, recipient: s.acs, nameID: "entra|" + email, email: email})
	if st, loc := b.postACS(t, s.connID, encryptAssertion(t, resp, spCert), relay); st != http.StatusSeeOther || loc.Query().Get("og_action") != "signed_in" {
		t.Fatalf("encrypted assertion: %d %v\n%s", st, loc, grepLogs(e.logs.String(), "saml"))
	}
}

func TestSAMLIdPInitiated(t *testing.T) {
	e := newEnv(t)
	s := newSSOSetup(t, e, nil)
	email := "idp@" + s.domain
	unsolicited := func() string {
		return s.idp.response(t, assertion{audience: s.audience, recipient: s.acs, nameID: "entra|" + email, email: email})
	}

	// Refused unless the connection accepts IdP-initiated sign-in.
	if st, _ := e.browser().postACS(t, s.connID, unsolicited(), ""); st != 400 {
		t.Fatalf("unsolicited, not enabled: %d", st)
	}
	if res := s.op.do("PUT", "/v1/admin/sso/connections/"+s.connID, merge(s.input, map[string]any{
		"idp_initiated_app_id": s.appID, "idp_initiated_redirect_uri": "https://evil.example/cb"})); res.status != 422 {
		t.Fatalf("unregistered landing URI: %d", res.status)
	}
	s.update(t, map[string]any{"idp_initiated_app_id": s.appID, "idp_initiated_redirect_uri": "https://app.example.com/callback"})

	resp := unsolicited()
	b := e.browser()
	st, loc := b.postACS(t, s.connID, resp, "")
	if st != http.StatusSeeOther || loc.Host != "app.example.com" || loc.Query().Get("og_action") != "signed_in" {
		t.Fatalf("idp-initiated: %d %v\n%s", st, loc, grepLogs(e.logs.String(), "saml"))
	}
	b.csrf = b.expect(200, "GET", "/v1/csrf", nil).json(t)["csrf_token"].(string)
	b.adopt(b.expect(200, "POST", "/v1/token/refresh", nil, noAuth()))
	if me := b.expect(200, "GET", "/v1/me", nil).json(t); me["email"] != email {
		t.Fatalf("me: %v", me)
	}
	// The same response can't be used twice.
	if _, loc := e.browser().postACS(t, s.connID, resp, ""); loc.Query().Get("og_error") != "sso_invalid_response" {
		t.Fatalf("replayed: %v", loc)
	}
	// A response to someone's SP-initiated request can't be passed off as
	// unsolicited.
	solicited := s.idp.response(t, assertion{inResponseTo: "_" + uuid.NewString(), audience: s.audience, recipient: s.acs, nameID: "entra|" + email, email: email})
	if _, loc := e.browser().postACS(t, s.connID, solicited, ""); loc.Query().Get("og_error") != "sso_invalid_response" {
		t.Fatalf("solicited response posted unsolicited: %v", loc)
	}
}

// logoutRequest is an IdP's LogoutRequest for nameID, signed (or not).
func (idp *samlIDP) logoutRequest(t *testing.T, destination, nameID string, signed bool) string {
	t.Helper()
	raw := fmt.Sprintf(`<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_l%s" Version="2.0" IssueInstant="%s" Destination="%s"><saml:Issuer>%s</saml:Issuer><saml:NameID>%s</saml:NameID></samlp:LogoutRequest>`,
		strings.ReplaceAll(uuid.NewString(), "-", ""), time.Now().UTC().Format("2006-01-02T15:04:05Z"), destination, idpEntity, nameID)
	doc := etree.NewDocument()
	if err := doc.ReadFromString(raw); err != nil {
		t.Fatal(err)
	}
	if signed {
		sc := dsig.NewDefaultSigningContext(idp.keys)
		sc.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
		el, err := sc.SignEnveloped(doc.Root())
		if err != nil {
			t.Fatal(err)
		}
		doc.SetRoot(el)
	}
	out, _ := doc.WriteToString()
	return base64.StdEncoding.EncodeToString([]byte(out))
}

func TestSAMLSingleLogout(t *testing.T) {
	e := newEnv(t)
	s := newSSOSetup(t, e, map[string]any{"idp_slo_url": "https://idp.acme.example/slo"})
	email := "slo@" + s.domain
	b := s.signIn(t, email, assertion{})
	slo := "/saml/" + s.connID + "/slo"
	post := func(req string) response {
		return e.client().do("POST", slo, nil, rawBody("application/x-www-form-urlencoded", url.Values{"SAMLRequest": {req}, "RelayState": {"r1"}}.Encode()))
	}

	if res := post(s.idp.logoutRequest(t, "http://auth.test"+slo, "entra|"+email, false)); res.status != 400 {
		t.Fatalf("unsigned logout request: %d", res.status)
	}
	b.expect(200, "GET", "/v1/me", nil)

	res := post(s.idp.logoutRequest(t, "http://auth.test"+slo, "entra|"+email, true))
	body := string(res.body)
	if res.status != 200 || !strings.Contains(body, `action="https://idp.acme.example/slo"`) || !strings.Contains(body, `name="SAMLResponse"`) ||
		!strings.Contains(res.header.Get("Content-Security-Policy"), "form-action https://idp.acme.example") {
		t.Fatalf("logout response page: %d %s", res.status, body)
	}
	if res := b.do("GET", "/v1/me", nil); res.status != 401 {
		t.Fatalf("session survived single logout: %d", res.status)
	}
	// An unknown user is fine: there's nothing to end.
	if res := post(s.idp.logoutRequest(t, "http://auth.test"+slo, "entra|nobody@"+s.domain, true)); res.status != 200 {
		t.Fatalf("unknown user: %d", res.status)
	}
}
