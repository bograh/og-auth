package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"github.com/og-auth/og-auth/server/internal/service"
)

// oidcFake is an OpenID provider whose issuer is base + a path: a tenant
// for Microsoft, nothing for a generic IdP or Apple. It enforces PKCE and,
// when appleKey is set, checks the client secret is a JWT Apple would
// accept: ES256 by that key, from the team, for the client.
type oidcFake struct {
	srv      *httptest.Server
	key      *rsa.PrivateKey
	appleKey *ecdsa.PublicKey
	teamID   string

	mu     sync.Mutex
	codes  map[string]fakeGrant
	issuer func(r *http.Request) string // the iss put in ID tokens
}

type fakeGrant struct {
	challenge, nonce, clientID string
	claims                     map[string]any
}

func newOIDCFake(t *testing.T) *oidcFake {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &oidcFake{key: key, codes: map[string]fakeGrant{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *oidcFake) serve(w http.ResponseWriter, r *http.Request) {
	writeJSON := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	prefix, suffix := splitSuffix(r.URL.Path)
	base := f.srv.URL + prefix
	switch suffix {
	case "/.well-known/openid-configuration":
		issuer := base
		if strings.HasSuffix(prefix, "/common/v2.0") {
			issuer = f.srv.URL + "/{tenantid}/v2.0" // as Microsoft's multi-tenant discovery does
		}
		writeJSON(map[string]any{"issuer": issuer, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token",
			"jwks_uri": base + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"}})
	case "/jwks":
		writeJSON(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &f.key.PublicKey, KeyID: "fake-1", Algorithm: "RS256", Use: "sig"}}})
	case "/token":
		_ = r.ParseForm()
		f.mu.Lock()
		g, ok := f.codes[r.Form.Get("code")]
		delete(f.codes, r.Form.Get("code"))
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		ok = ok && base64.RawURLEncoding.EncodeToString(sum[:]) == g.challenge && r.Form.Get("client_id") == g.clientID
		if f.appleKey != nil {
			ok = ok && f.validAppleSecret(r.Form.Get("client_secret"), g.clientID, base)
		} else {
			ok = ok && r.Form.Get("client_secret") == "idp-client-secret"
		}
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(map[string]string{"error": "invalid_grant"})
			return
		}
		claims := map[string]any{"iss": base, "aud": g.clientID, "nonce": g.nonce,
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
		for k, v := range g.claims {
			claims[k] = v
		}
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: f.key, KeyID: "fake-1"}}, nil)
		idToken, _ := jwt.Signed(signer).Claims(claims).Serialize()
		writeJSON(map[string]any{"access_token": "fake-access", "token_type": "Bearer", "expires_in": 3600, "id_token": idToken})
	default:
		http.NotFound(w, r)
	}
}

// splitSuffix splits /tenant/v2.0/token into /tenant/v2.0 and /token.
func splitSuffix(path string) (string, string) {
	for _, s := range []string{"/.well-known/openid-configuration", "/jwks", "/token", "/authorize"} {
		if strings.HasSuffix(path, s) {
			return strings.TrimSuffix(path, s), s
		}
	}
	return path, ""
}

func (f *oidcFake) validAppleSecret(secret, clientID, audience string) bool {
	tok, err := jwt.ParseSigned(secret, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || tok.Headers[0].KeyID != "KEYID12345" {
		return false
	}
	var c jwt.Claims
	if tok.Claims(f.appleKey, &c) != nil {
		return false
	}
	return c.Issuer == f.teamID && c.Subject == clientID && c.Audience.Contains(audience) &&
		c.Expiry != nil && c.Expiry.Time().Sub(time.Now()) <= 6*time.Minute
}

// approve plays the user consenting; claims go into the ID token.
func (f *oidcFake) approve(t *testing.T, authURL string, claims map[string]any) string {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("state") == "" {
		t.Fatalf("authorization request lacks PKCE, nonce or state: %s", authURL)
	}
	code := "code-" + uuid.NewString()
	f.mu.Lock()
	f.codes[code] = fakeGrant{challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), clientID: q.Get("client_id"), claims: claims}
	f.mu.Unlock()
	return code
}

// socialSignIn runs a provider round trip for a browser and returns the
// query the app's page receives.
func socialSignIn(t *testing.T, c *client, f *oidcFake, provider string, appID uuid.UUID, claims map[string]any) url.Values {
	t.Helper()
	authURL, state := c.beginOAuth(provider, appID)
	if !strings.HasPrefix(authURL, f.srv.URL) {
		t.Fatalf("authorization URL %s is not the provider's", authURL)
	}
	return c.finishOAuth(provider, f.approve(t, authURL, claims), state)
}

func signedInMe(t *testing.T, c *client) map[string]any {
	t.Helper()
	c.csrf = c.expect(200, "GET", "/v1/csrf", nil).json(t)["csrf_token"].(string)
	c.adopt(c.expect(200, "POST", "/v1/token/refresh", nil, noAuth()))
	return c.expect(200, "GET", "/v1/me", nil).json(t)
}

func TestGenericOIDCProvider(t *testing.T) {
	e := newEnv(t)
	f := newOIDCFake(t)
	op := e.operator()
	slug := "acme-" + strings.ToLower(uuid.NewString()[:6])

	for name, body := range map[string]map[string]any{
		"missing issuer":   {"type": "oidc", "slug": slug, "name": "Acme ID", "client_id": "x", "client_secret": "y"},
		"reserved slug":    {"type": "oidc", "slug": "google", "name": "G", "issuer": f.srv.URL, "client_id": "x", "client_secret": "y"},
		"issuer on google": {"type": "google", "issuer": f.srv.URL, "client_id": "x", "client_secret": "y"},
		"not a URL":        {"type": "oidc", "slug": slug, "name": "Acme ID", "issuer": "acme", "client_id": "x", "client_secret": "y"},
	} {
		if res := op.do("POST", "/v1/admin/providers", body); res.status != 422 {
			t.Errorf("%s: %d %s", name, res.status, res.body)
		}
	}
	p := op.expect(201, "POST", "/v1/admin/providers", map[string]any{"type": "oidc", "slug": slug, "name": "Acme ID", "issuer": f.srv.URL,
		"client_id": "idp-client-id", "client_secret": "idp-client-secret", "enabled": true}).json(t)
	if p["slug"] != slug || p["issuer"] != f.srv.URL || p["client_secret"] != nil {
		t.Fatalf("provider: %v", p)
	}

	appID := e.newApp("spa", spaOrigin)
	info := e.browser().expect(200, "GET", "/v1/apps/"+appID.String(), nil).json(t)
	if gp := info["oidc_providers"].([]any); len(gp) != 1 || gp[0].(map[string]any)["slug"] != slug || gp[0].(map[string]any)["name"] != "Acme ID" {
		t.Fatalf("generic providers not advertised: %v", info)
	}

	email := uniqueEmail("acme")
	c := e.browser()
	q := socialSignIn(t, c, f, slug, appID, map[string]any{"sub": "u-1", "email": email, "email_verified": true, "name": "Esi Acheampong"})
	if q.Get("og_action") != "signed_in" {
		t.Fatalf("sign-in: %v", q)
	}
	if me := signedInMe(t, c); me["email"] != email || me["display_name"] != "Esi Acheampong" {
		t.Fatalf("me: %v", me)
	}
	// An unverified address is refused.
	if q := socialSignIn(t, e.browser(), f, slug, appID, map[string]any{"sub": "u-2", "email": uniqueEmail("x"), "email_verified": false}); q.Get("og_error") != "email_not_verified" {
		t.Fatalf("unverified email: %v", q)
	}
	// Disabled providers can't be used.
	op.expect(200, "PATCH", "/v1/admin/providers/"+p["id"].(string), map[string]any{"enabled": false})
	if res := e.browser().do("GET", "/v1/oauth/"+slug+"/authorize?app_id="+appID.String()+"&redirect_uri="+url.QueryEscape(spaCallback), nil); res.status != 404 {
		t.Fatalf("disabled provider: %d", res.status)
	}
}

func TestMicrosoftSignIn(t *testing.T) {
	e := newEnv(t)
	f := newOIDCFake(t)
	e.svc.OAuth["microsoft"] = service.OAuthEndpoints{Issuer: f.srv.URL}
	op := e.operator()
	tenant := uuid.NewString()
	appID := e.newApp("spa", spaOrigin)

	op.expect(201, "POST", "/v1/admin/providers", map[string]any{"type": "microsoft", "tenant": "common",
		"client_id": "idp-client-id", "client_secret": "idp-client-secret", "enabled": true})

	// Multi-tenant: each token's issuer is its own tenant's.
	email := uniqueEmail("entra")
	c := e.browser()
	q := socialSignIn(t, c, f, "microsoft", appID, map[string]any{"sub": "ms-1", "tid": tenant,
		"iss": f.srv.URL + "/" + tenant + "/v2.0", "email": email, "xms_edov": true, "name": "Yaw Asare"})
	if q.Get("og_action") != "signed_in" {
		t.Fatalf("microsoft sign-in: %v", q)
	}
	if me := signedInMe(t, c); me["email"] != email {
		t.Fatalf("me: %v", me)
	}
	// A token whose issuer names another tenant than its tid is refused.
	if q := socialSignIn(t, e.browser(), f, "microsoft", appID, map[string]any{"sub": "ms-2", "tid": tenant,
		"iss": f.srv.URL + "/" + uuid.NewString() + "/v2.0", "email": uniqueEmail("x"), "xms_edov": true}); q.Get("og_error") != "profile_failed" {
		t.Fatalf("mismatched tenant: %v", q)
	}
	// nOAuth: an address a directory admin typed in, without Microsoft's
	// domain-owner verification, is not trusted.
	if q := socialSignIn(t, e.browser(), f, "microsoft", appID, map[string]any{"sub": "ms-3", "tid": tenant,
		"iss": f.srv.URL + "/" + tenant + "/v2.0", "email": email, "email_verified": true}); q.Get("og_error") != "email_not_verified" {
		t.Fatalf("unverified Entra address: %v", q)
	}
	// Personal accounts are verified by Microsoft.
	personal := "9188040d-6c67-4c5b-b112-36a304b66dad"
	if q := socialSignIn(t, e.browser(), f, "microsoft", appID, map[string]any{"sub": "ms-4", "tid": personal,
		"iss": f.srv.URL + "/" + personal + "/v2.0", "email": uniqueEmail("outlook")}); q.Get("og_action") != "signed_in" {
		t.Fatalf("personal account: %v", q)
	}
}

func TestAppleSignIn(t *testing.T) {
	e := newEnv(t)
	f := newOIDCFake(t)
	e.svc.OAuth["apple"] = service.OAuthEndpoints{Issuer: f.srv.URL}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	p8 := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	f.appleKey, f.teamID = &key.PublicKey, "TEAMID1234"
	op := e.operator()

	if res := op.do("POST", "/v1/admin/providers", map[string]any{"type": "apple", "team_id": "TEAMID1234", "key_id": "KEYID12345",
		"client_id": "com.example.web", "client_secret": "not-a-key"}); res.status != 422 {
		t.Fatalf("bad key: %d", res.status)
	}
	p := op.expect(201, "POST", "/v1/admin/providers", map[string]any{"type": "apple", "team_id": "TEAMID1234", "key_id": "KEYID12345",
		"client_id": "com.example.web", "client_secret": p8, "enabled": true}).json(t)
	if p["team_id"] != "TEAMID1234" || p["key_id"] != "KEYID12345" || strings.Contains(mustString(p), "PRIVATE KEY") {
		t.Fatalf("provider: %v", p)
	}

	appID := e.newApp("spa", spaOrigin)
	c := e.browser()
	authURL, state := c.beginOAuth("apple", appID)
	u, _ := url.Parse(authURL)
	if u.Query().Get("response_mode") != "form_post" || u.Query().Get("scope") != "name email" {
		t.Fatalf("authorization URL: %s", authURL)
	}
	email := uniqueEmail("privaterelay")
	code := f.approve(t, authURL, map[string]any{"sub": "001234.abcd", "email": email, "email_verified": "true"})
	// Apple posts back, with the name on the first sign-in only.
	form := url.Values{"code": {code}, "state": {state}, "user": {`{"name":{"firstName":"Akosua","lastName":"Darko"},"email":"` + email + `"}`}}
	req, _ := http.NewRequest("POST", e.srv.URL+"/v1/oauth/apple/callback", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://appleid.apple.com")
	res, err := c.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	loc, _ := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != http.StatusSeeOther || loc.Query().Get("og_action") != "signed_in" {
		t.Fatalf("apple callback: %d %v\n%s", res.StatusCode, loc, grepLogs(e.logs.String(), "oauth"))
	}
	if me := signedInMe(t, c); me["email"] != email || me["display_name"] != "Akosua Darko" {
		t.Fatalf("me: %v", me)
	}
}
