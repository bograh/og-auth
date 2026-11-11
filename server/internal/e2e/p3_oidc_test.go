package e2e

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
)

const rpRedirect = "https://rp.example.com/callback"

// oidcSetup is a project acting as an OpenID provider: a portal app where
// users sign in, and a relying party.
type oidcSetup struct {
	e         *env
	portal    uuid.UUID
	client    uuid.UUID
	secret    string // empty for a public client
	user      *client
	userEmail string
}

func newOIDCSetup(t *testing.T, e *env, confidential bool) *oidcSetup {
	t.Helper()
	op := e.operator()
	portal := e.newApp("spa", spaOrigin)
	op.expect(200, "PUT", "/v1/admin/oidc", map[string]any{"portal_app_id": portal})
	rp := op.expect(201, "POST", "/v1/admin/apps", map[string]any{
		"name": "Acme Forum", "type": "oidc", "redirect_uris": []string{rpRedirect},
	}).json(t)
	o := &oidcSetup{e: e, portal: portal, client: uuid.MustParse(rp["id"].(string))}
	if confidential {
		o.secret = op.expect(200, "POST", "/v1/admin/apps/"+o.client.String()+"/client-secret", nil).json(t)["client_secret"].(string)
	}
	o.user = e.browser()
	o.userEmail = o.user.register(portal)
	o.user.signIn(portal, o.userEmail, goodPass)
	return o
}

type pkce struct{ verifier, challenge string }

func newPKCE() pkce {
	v := strings.Repeat(strings.ReplaceAll(uuid.NewString(), "-", ""), 2) // 64 chars
	sum := sha256.Sum256([]byte(v))
	return pkce{verifier: v, challenge: base64.RawURLEncoding.EncodeToString(sum[:])}
}

// authorize starts an authorization request and returns the Location.
func (o *oidcSetup) authorize(t *testing.T, extra url.Values) *url.URL {
	t.Helper()
	q := url.Values{"client_id": {o.client.String()}, "redirect_uri": {rpRedirect}, "response_type": {"code"},
		"scope": {"openid email profile offline_access"}, "state": {"xyz"}, "nonce": {"n-0S6"}}
	for k, v := range extra {
		q[k] = v
	}
	res := o.e.client().do("GET", "/oauth2/authorize?"+q.Encode(), nil)
	if res.status != http.StatusFound {
		t.Fatalf("authorize: %d %s", res.status, res.body)
	}
	loc, err := url.Parse(res.header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

// form posts an application/x-www-form-urlencoded body, optionally with
// HTTP Basic client authentication.
func (e *env) form(t *testing.T, path string, v url.Values, basicUser, basicPass string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", e.srv.URL+path, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-For", "203.0.113.50")
	if basicUser != "" {
		req.SetBasicAuth(url.QueryEscape(basicUser), url.QueryEscape(basicPass))
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return res.StatusCode, m
}

// approve walks the user through the portal and returns the callback URL.
func (o *oidcSetup) approve(t *testing.T, loc *url.URL) *url.URL {
	t.Helper()
	id := loc.Query().Get("og_token")
	o.user.expect(200, "GET", "/v1/oauth2/requests/"+id, nil)
	to := o.user.expect(200, "POST", "/v1/oauth2/requests/"+id+"/decision", map[string]any{"approve": true}).json(t)["redirect_to"].(string)
	cb, err := url.Parse(to)
	if err != nil {
		t.Fatal(err)
	}
	return cb
}

func (o *oidcSetup) exchange(t *testing.T, code, verifier string) (int, map[string]any) {
	t.Helper()
	v := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {rpRedirect}, "code_verifier": {verifier}}
	if o.secret == "" {
		v.Set("client_id", o.client.String())
		return o.e.form(t, "/oauth2/token", v, "", "")
	}
	return o.e.form(t, "/oauth2/token", v, o.client.String(), o.secret)
}

func TestOIDCProviderAuthorizationCodeFlow(t *testing.T) {
	e := newEnv(t)
	o := newOIDCSetup(t, e, true)

	// Discovery.
	disc := e.client().expect(200, "GET", "/.well-known/openid-configuration", nil).json(t)
	if disc["issuer"] != "http://auth.test" || disc["token_endpoint"] != "http://auth.test/oauth2/token" ||
		!strings.Contains(string(mustJSON(disc["code_challenge_methods_supported"])), "S256") {
		t.Fatalf("discovery: %v", disc)
	}
	e.client().expect(200, "GET", "/v1/.well-known/openid-configuration", nil)

	// Bad requests: shown when the client can't be trusted, else redirected.
	if res := e.client().do("GET", "/oauth2/authorize?client_id="+uuid.NewString()+"&redirect_uri="+url.QueryEscape(rpRedirect), nil); res.status != 400 ||
		!strings.Contains(string(res.body), "not registered") {
		t.Fatalf("unknown client: %d", res.status)
	}
	if res := e.client().do("GET", "/oauth2/authorize?client_id="+o.client.String()+"&redirect_uri="+url.QueryEscape("https://evil.example/cb"), nil); res.status != 400 {
		t.Fatalf("unregistered redirect: %d", res.status)
	}
	noPKCE := o.authorize(t, nil)
	if noPKCE.Host != "rp.example.com" || noPKCE.Query().Get("error") != "invalid_request" || noPKCE.Query().Get("state") != "xyz" ||
		noPKCE.Query().Get("iss") != "http://auth.test" {
		t.Fatalf("missing PKCE: %s", noPKCE)
	}
	if loc := o.authorize(t, url.Values{"scope": {"email"}, "code_challenge": {newPKCE().challenge}, "code_challenge_method": {"S256"}}); loc.Query().Get("error") != "invalid_scope" {
		t.Fatalf("no openid scope: %s", loc)
	}

	// The happy path: portal, consent, code, tokens.
	p := newPKCE()
	loc := o.authorize(t, url.Values{"code_challenge": {p.challenge}, "code_challenge_method": {"S256"}})
	if loc.Host != "app.example.com" || loc.Query().Get("og_action") != "authorize" || loc.Query().Get("og_token") == "" {
		t.Fatalf("not sent to the portal: %s", loc)
	}
	reqID := loc.Query().Get("og_token")
	info := o.user.expect(200, "GET", "/v1/oauth2/requests/"+reqID, nil).json(t)
	if info["client_name"] != "Acme Forum" || info["consent_required"] != true {
		t.Fatalf("request info: %v", info)
	}
	// Another user (another session) of the project cannot see it either
	// way: it is bound only by the portal, but a stranger has no token.
	e.client().expect(401, "GET", "/v1/oauth2/requests/"+reqID, nil)
	cb := o.approve(t, loc)
	code := cb.Query().Get("code")
	if cb.Host != "rp.example.com" || code == "" || cb.Query().Get("state") != "xyz" || cb.Query().Get("iss") != "http://auth.test" {
		t.Fatalf("callback: %s", cb)
	}
	// Client authentication comes first: a wrong secret does not burn the code.
	if st, body := e.form(t, "/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {rpRedirect}, "code_verifier": {p.verifier}},
		o.client.String(), "ogcs_wrong"); st != 401 || body["error"] != "invalid_client" {
		t.Fatalf("wrong secret: %d %v", st, body)
	}
	st, tok := o.exchange(t, code, p.verifier)
	if st != 200 || tok["token_type"] != "Bearer" || tok["id_token"] == nil || tok["refresh_token"] == nil ||
		!strings.Contains(tok["scope"].(string), "email") {
		t.Fatalf("token: %d %v", st, tok)
	}
	if st, body := o.exchange(t, code, p.verifier); st != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("code reuse: %d %v", st, body)
	}

	// The ID token verifies with an independent OIDC library.
	ctx := context.Background()
	verifier := oidc.NewVerifier("http://auth.test", oidc.NewRemoteKeySet(ctx, e.srv.URL+"/.well-known/jwks.json"),
		&oidc.Config{ClientID: o.client.String(), SupportedSigningAlgs: []string{"EdDSA", "ES256"}})
	idt, err := verifier.Verify(ctx, tok["id_token"].(string))
	if err != nil {
		t.Fatalf("go-oidc rejected the ID token: %v", err)
	}
	var idClaims struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		Name          string `json:"name"`
	}
	if err := idt.Claims(&idClaims); err != nil || idt.Nonce != "n-0S6" || idClaims.Email != o.userEmail || !idClaims.EmailVerified || idClaims.Name != "Dana" {
		t.Fatalf("id token claims: %+v nonce=%q %v", idClaims, idt.Nonce, err)
	}

	// userinfo answers the relying party's token, and only that.
	rp := e.client()
	rp.access = tok["access_token"].(string)
	ui := rp.expect(200, "GET", "/oauth2/userinfo", nil).json(t)
	if ui["sub"] != idt.Subject || ui["email"] != o.userEmail {
		t.Fatalf("userinfo: %v", ui)
	}
	if res := o.user.do("GET", "/oauth2/userinfo", nil); res.status != 401 {
		t.Fatalf("a first-party token at userinfo: %d", res.status)
	}
	// ...and the relying party's token opens nothing else.
	if res := rp.do("GET", "/v1/me", nil); res.status != 403 || res.code(t) != "delegated_token" {
		t.Fatalf("delegated token on /v1/me: %d %s", res.status, res.body)
	}
	if res := rp.do("POST", "/v1/me/password", map[string]any{"current_password": goodPass, "new_password": "pwned-pwned-pwned-1"}); res.status != 403 {
		t.Fatalf("delegated token changed the password: %d", res.status)
	}
	if res := rp.do("GET", "/v1/admin/users", nil); res.status != 403 {
		t.Fatalf("delegated token on the admin API: %d", res.status)
	}

	// Refresh rotates; reuse is refused.
	refresh := tok["refresh_token"].(string)
	st, tok2 := e.form(t, "/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}, o.client.String(), o.secret)
	if st != 200 || tok2["refresh_token"] == refresh || tok2["id_token"] == nil {
		t.Fatalf("refresh: %d %v", st, tok2)
	}
	// Within the grace window a retry gets the same pair back (a lost
	// response is not theft); after it, reuse is refused and the session ends.
	e.advance(e.cfg.Security.RefreshGrace + time.Second)
	if st, body := e.form(t, "/oauth2/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}}, o.client.String(), o.secret); st != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("refresh reuse: %d %v", st, body)
	}

	// The second time, consent is remembered.
	p2 := newPKCE()
	loc2 := o.authorize(t, url.Values{"code_challenge": {p2.challenge}, "code_challenge_method": {"S256"}})
	if again := o.user.expect(200, "GET", "/v1/oauth2/requests/"+loc2.Query().Get("og_token"), nil).json(t); again["consent_required"] != false {
		t.Fatalf("consent asked again: %v", again)
	}
	cb2 := o.approve(t, loc2)
	_, tok3 := o.exchange(t, cb2.Query().Get("code"), p2.verifier)
	rp.access = tok3["access_token"].(string)
	rp.expect(200, "GET", "/oauth2/userinfo", nil)

	// The user sees the app and can cut it off.
	apps := o.user.expect(200, "GET", "/v1/me/connected-apps", nil).json(t)["data"].([]any)
	if len(apps) != 1 || apps[0].(map[string]any)["name"] != "Acme Forum" {
		t.Fatalf("connected apps: %v", apps)
	}
	o.user.expect(204, "DELETE", "/v1/me/connected-apps/"+o.client.String(), nil)
	rp.expect(401, "GET", "/oauth2/userinfo", nil)

	// A relying party is not a first-party app: no direct sign-in.
	if res := e.client().do("POST", "/v1/signin/password", map[string]any{"app_id": o.client, "email": o.userEmail, "password": goodPass}); res.status != 400 {
		t.Fatalf("password sign-in to a relying party: %d %s", res.status, res.body)
	}
}

func TestOIDCPublicClientsAndRevocation(t *testing.T) {
	e := newEnv(t)
	o := newOIDCSetup(t, e, false)

	p := newPKCE()
	cb := o.approve(t, o.authorize(t, url.Values{"code_challenge": {p.challenge}, "code_challenge_method": {"S256"}}))
	// The verifier must match the challenge.
	if st, body := o.exchange(t, cb.Query().Get("code"), newPKCE().verifier); st != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("wrong verifier: %d %v", st, body)
	}
	cb = o.approve(t, o.authorize(t, url.Values{"code_challenge": {p.challenge}, "code_challenge_method": {"S256"}}))
	// A public client presenting a secret is refused.
	if st, _ := e.form(t, "/oauth2/token", url.Values{"grant_type": {"authorization_code"}, "code": {cb.Query().Get("code")},
		"redirect_uri": {rpRedirect}, "code_verifier": {p.verifier}}, o.client.String(), "anything"); st != 401 {
		t.Fatalf("public client with a secret: %d", st)
	}
	cb = o.approve(t, o.authorize(t, url.Values{"code_challenge": {p.challenge}, "code_challenge_method": {"S256"}}))
	st, tok := o.exchange(t, cb.Query().Get("code"), p.verifier)
	if st != 200 {
		t.Fatalf("public client exchange: %d %v", st, tok)
	}

	// CORS: browser-based relying parties may call the protocol endpoints.
	pre, _ := http.NewRequest("OPTIONS", e.srv.URL+"/oauth2/token", nil)
	pre.Header.Set("Origin", "https://rp.example.com")
	pre.Header.Set("Access-Control-Request-Method", "POST")
	res, err := http.DefaultClient.Do(pre)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.Header.Get("Access-Control-Allow-Origin") != "*" || res.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("token endpoint CORS: %v", res.Header)
	}

	// RFC 7009: revocation ends the delegated session.
	rp := e.client()
	rp.access = tok["access_token"].(string)
	rp.expect(200, "GET", "/oauth2/userinfo", nil)
	if st, _ := e.form(t, "/oauth2/revoke", url.Values{"token": {tok["refresh_token"].(string)}, "client_id": {o.client.String()}}, "", ""); st != 200 {
		t.Fatalf("revoke: %d", st)
	}
	rp.expect(401, "GET", "/oauth2/userinfo", nil)
	// Unknown tokens succeed silently.
	if st, _ := e.form(t, "/oauth2/revoke", url.Values{"token": {"nonsense"}, "client_id": {o.client.String()}}, "", ""); st != 200 {
		t.Fatalf("revoke unknown: %d", st)
	}

	// Denying consent sends the user back with access_denied.
	loc := o.authorize(t, url.Values{"code_challenge": {p.challenge}, "code_challenge_method": {"S256"}})
	to := o.user.expect(200, "POST", "/v1/oauth2/requests/"+loc.Query().Get("og_token")+"/decision", map[string]any{"approve": false}).json(t)["redirect_to"].(string)
	if !strings.Contains(to, "error=access_denied") || !strings.HasPrefix(to, rpRedirect) {
		t.Fatalf("deny: %s", to)
	}
	// prompt=none goes to the portal, marked silent (TestOIDCSilentSignIn).
	if loc := o.authorize(t, url.Values{"prompt": {"none"}, "code_challenge": {p.challenge}, "code_challenge_method": {"S256"}}); loc.Query().Get("og_prompt") != "none" {
		t.Fatalf("prompt=none: %s", loc)
	}
}

func mustJSON(v any) []byte {
	raw, _ := json.Marshal(v)
	return raw
}
