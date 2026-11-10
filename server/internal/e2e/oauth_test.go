package e2e

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"hash/crc32"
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

// fakeIDP stands in for Google (OIDC) and GitHub (OAuth 2.0 + REST API).
// Its token endpoints enforce PKCE the way the real ones do.
type fakeIDP struct {
	srv *httptest.Server
	key *rsa.PrivateKey
	now func() time.Time

	mu    sync.Mutex
	codes map[string]idpGrant
	// Knobs for failure cases.
	wrongNonce bool
}

type idpGrant struct {
	challenge, nonce, clientID string
	profile                    idpProfile
}

type idpProfile struct {
	Sub           string
	Email         string
	EmailVerified bool
	Name          string
}

func newFakeIDP(t *testing.T, now func() time.Time) *fakeIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIDP{key: key, now: now, codes: map[string]idpGrant{}}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]any{
			"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/authorize", "token_endpoint": f.srv.URL + "/token",
			"jwks_uri": f.srv.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "idp-1", Algorithm: "RS256", Use: "sig"}}})
	})

	// take validates the grant: single-use code, matching client, and PKCE.
	take := func(r *http.Request) (idpGrant, bool) {
		_ = r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		g, ok := f.codes[r.Form.Get("code")]
		delete(f.codes, r.Form.Get("code"))
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		pkceOK := base64.RawURLEncoding.EncodeToString(sum[:]) == g.challenge
		return g, ok && pkceOK && r.Form.Get("client_id") == g.clientID && r.Form.Get("client_secret") == "idp-client-secret"
	}
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		g, ok := take(r)
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "invalid_grant"})
			return
		}
		nonce := g.nonce
		if f.wrongNonce {
			nonce = "some-other-nonce"
		}
		signer, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "idp-1"}}, nil)
		idToken, _ := jwt.Signed(signer).Claims(map[string]any{
			"iss": f.srv.URL, "aud": g.clientID, "sub": g.profile.Sub, "nonce": nonce,
			"iat": f.now().Unix(), "exp": f.now().Add(time.Hour).Unix(),
			"email": g.profile.Email, "email_verified": g.profile.EmailVerified, "name": g.profile.Name,
		}).Serialize()
		writeJSON(w, map[string]any{"access_token": "idp-access", "token_type": "Bearer", "expires_in": 3600, "id_token": idToken})
	})

	// GitHub.
	githubTokens := map[string]idpProfile{}
	mux.HandleFunc("/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		g, ok := take(r)
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			writeJSON(w, map[string]string{"error": "bad_verification_code"})
			return
		}
		tok := "gho_" + uuid.NewString()
		f.mu.Lock()
		githubTokens[tok] = g.profile
		f.mu.Unlock()
		writeJSON(w, map[string]any{"access_token": tok, "token_type": "bearer"})
	})
	profileFor := func(r *http.Request) (idpProfile, bool) {
		f.mu.Lock()
		defer f.mu.Unlock()
		p, ok := githubTokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		return p, ok
	}
	mux.HandleFunc("/api/user", func(w http.ResponseWriter, r *http.Request) {
		p, ok := profileFor(r)
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// GitHub keys users by a numeric ID; derive one per test profile.
		writeJSON(w, map[string]any{"id": crc32.ChecksumIEEE([]byte(p.Sub)), "login": p.Sub, "name": p.Name})
	})
	mux.HandleFunc("/api/user/emails", func(w http.ResponseWriter, r *http.Request) {
		p, ok := profileFor(r)
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		writeJSON(w, []map[string]any{
			{"email": "secondary-" + p.Email, "primary": false, "verified": true},
			{"email": p.Email, "primary": true, "verified": p.EmailVerified},
		})
	})
	return f
}

// approve plays the user consenting at the provider: it records a code for
// the authorization request and returns it.
func (f *fakeIDP) approve(t *testing.T, authURL string, profile idpProfile) string {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("state") == "" || q.Get("nonce") == "" {
		t.Fatalf("authorization request lacks PKCE S256, state or nonce: %s", authURL)
	}
	code := "code-" + uuid.NewString()
	f.mu.Lock()
	f.codes[code] = idpGrant{challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), clientID: q.Get("client_id"), profile: profile}
	f.mu.Unlock()
	return code
}

const spaCallback = "https://app.example.com/callback"

func (e *env) enableProvider(providerType string) {
	e.t.Helper()
	enabled, cid, secret := true, "idp-client-id", "idp-client-secret"
	if _, err := e.svc.AdminCreateProvider(context.Background(), service.RequestMeta{}, service.Actor{Type: "system"},
		service.ProviderInput{Type: &providerType, ClientID: &cid, ClientSecret: &secret, Enabled: &enabled}); err != nil {
		// Providers are global and the database is shared between tests.
		if se, ok := err.(*service.Error); !ok || se.Code != "provider_exists" { //nolint:errorlint // test helper
			e.t.Fatalf("enable provider: %v", err)
		}
	}
}

// begin starts a social login and returns the provider URL and state.
func (c *client) beginOAuth(provider string, appID uuid.UUID) (authURL, state string) {
	c.t.Helper()
	res := c.expect(302, "GET", "/v1/oauth/"+provider+"/authorize?app_id="+appID.String()+"&redirect_uri="+url.QueryEscape(spaCallback)+"&state=client-xyz", nil)
	authURL = res.header.Get("Location")
	u, _ := url.Parse(authURL)
	return authURL, u.Query().Get("state")
}

// finishOAuth delivers the provider's redirect and returns the query the
// app's page would receive.
func (c *client) finishOAuth(provider, code, state string) url.Values {
	c.t.Helper()
	res := c.expect(302, "GET", "/v1/oauth/"+provider+"/callback?code="+code+"&state="+state, nil)
	loc, err := url.Parse(res.header.Get("Location"))
	if err != nil || !strings.HasPrefix(res.header.Get("Location"), spaCallback+"?") {
		c.t.Fatalf("callback redirected to %q, want the registered redirect URI", res.header.Get("Location"))
	}
	return loc.Query()
}

func TestGoogleSignIn(t *testing.T) {
	e := newEnv(t)
	e.enableProvider("google")
	appID := e.newApp("spa", spaOrigin)
	c := e.browser()
	email := uniqueEmail("gmail")
	profile := idpProfile{Sub: "google-" + email, Email: email, EmailVerified: true, Name: "Ama Mensah"}

	if info := c.expect(200, "GET", "/v1/apps/"+appID.String(), nil); !strings.Contains(string(info.body), `"google"`) {
		t.Fatalf("enabled provider not advertised: %s", info.body)
	}

	authURL, state := c.beginOAuth("google", appID)
	if !strings.HasPrefix(authURL, e.idp.srv.URL+"/authorize?") || !strings.Contains(authURL, "scope=openid+email+profile") ||
		!strings.Contains(authURL, url.QueryEscape("http://auth.test/v1/oauth/google/callback")) {
		t.Fatalf("authorization URL: %s", authURL)
	}
	q := c.finishOAuth("google", e.idp.approve(t, authURL, profile), state)
	if q.Get("og_action") != "signed_in" || q.Get("state") != "client-xyz" || q.Get("og_error") != "" {
		t.Fatalf("redirect query: %v", q)
	}
	// No token ever appears in the redirect URL; the session is the cookie.
	if strings.Contains(q.Encode(), "rt_") || strings.Contains(q.Encode(), "eyJ") {
		t.Fatalf("token leaked into the redirect URL: %v", q)
	}
	c.csrf = c.expect(200, "GET", "/v1/csrf", nil).json(t)["csrf_token"].(string)
	c.adopt(c.expect(200, "POST", "/v1/token/refresh", nil, noAuth()))
	me := c.expect(200, "GET", "/v1/me", nil).json(t)
	if me["email"] != email || me["email_verified"] != true || me["display_name"] != "Ama Mensah" || me["status"] != "active" {
		t.Fatalf("/me after social sign-up: %v", me)
	}

	// Signing in again with the same Google account reaches the same user.
	again := e.browser()
	authURL, state = again.beginOAuth("google", appID)
	again.finishOAuth("google", e.idp.approve(t, authURL, profile), state)
	again.csrf = again.expect(200, "GET", "/v1/csrf", nil).json(t)["csrf_token"].(string)
	again.adopt(again.expect(200, "POST", "/v1/token/refresh", nil, noAuth()))
	if id := again.expect(200, "GET", "/v1/me", nil).json(t)["id"]; id != me["id"] {
		t.Fatalf("second sign-in created a different user: %v vs %v", id, me["id"])
	}

	// The callback is single-use: replaying it does nothing.
	if res := e.browser().do("GET", "/v1/oauth/google/callback?code=anything&state="+state, nil); res.status != 400 || res.code(t) != "invalid_state" {
		t.Fatalf("replayed callback: %d %s", res.status, res.body)
	}
}

func TestSocialSignInRefusals(t *testing.T) {
	e := newEnv(t)
	e.enableProvider("google")
	appID := e.newApp("spa", spaOrigin)

	// An existing account whose address Og-Auth never verified is not
	// linked: whoever registered it may not own it (pre-hijacking).
	unverifiedOwner := uniqueEmail("unverified-owner")
	e.client().expect(202, "POST", "/v1/signup", map[string]any{"app_id": appID, "email": unverifiedOwner, "password": goodPass})
	c := e.browser()
	authURL, state := c.beginOAuth("google", appID)
	q := c.finishOAuth("google", e.idp.approve(t, authURL, idpProfile{Sub: "g-" + unverifiedOwner, Email: unverifiedOwner, EmailVerified: true}), state)
	if q.Get("og_error") != "account_exists" || c.cookies()["og_rt"] != nil {
		t.Fatalf("unverified existing account: query=%v cookies=%v", q, c.cookies())
	}

	// An address the provider has not verified proves nothing.
	c = e.browser()
	authURL, state = c.beginOAuth("google", appID)
	unverified := uniqueEmail("unverified")
	if q := c.finishOAuth("google", e.idp.approve(t, authURL, idpProfile{Sub: "g-" + unverified, Email: unverified, EmailVerified: false}), state); q.Get("og_error") != "email_not_verified" {
		t.Fatalf("unverified provider email: %v", q)
	}

	// The user cancels at the provider.
	c = e.browser()
	_, state = c.beginOAuth("google", appID)
	res := c.expect(302, "GET", "/v1/oauth/google/callback?error=access_denied&state="+state, nil)
	if !strings.Contains(res.header.Get("Location"), "og_error=access_denied") {
		t.Fatalf("cancelled: %s", res.header.Get("Location"))
	}

	// An ID token minted for a different request (nonce mismatch) is rejected.
	c = e.browser()
	authURL, state = c.beginOAuth("google", appID)
	e.idp.wrongNonce = true
	fresh := uniqueEmail("nonce")
	q = c.finishOAuth("google", e.idp.approve(t, authURL, idpProfile{Sub: "g-" + fresh, Email: fresh, EmailVerified: true}), state)
	e.idp.wrongNonce = false
	if q.Get("og_error") != "profile_failed" || c.cookies()["og_rt"] != nil {
		t.Fatalf("nonce mismatch: %v", q)
	}

	// A code obtained for another authorization request fails PKCE at the provider.
	c1, c2 := e.browser(), e.browser()
	url1, _ := c1.beginOAuth("google", appID)
	_, state2 := c2.beginOAuth("google", appID)
	stolen := e.idp.approve(t, url1, idpProfile{Sub: "g-x", Email: uniqueEmail("pkce"), EmailVerified: true})
	if q := c2.finishOAuth("google", stolen, state2); q.Get("og_error") != "exchange_failed" {
		t.Fatalf("code injection across requests: %v", q)
	}

	// State from one provider cannot be finished at another.
	e.enableProvider("github")
	c = e.browser()
	_, state = c.beginOAuth("google", appID)
	if res := c.do("GET", "/v1/oauth/github/callback?code=x&state="+state, nil); res.status != 400 {
		t.Fatalf("cross-provider state: %d", res.status)
	}

	// Bad starts.
	base := "/v1/oauth/google/authorize?app_id=" + appID.String() + "&redirect_uri="
	for name, tc := range map[string]struct {
		path string
		want int
	}{
		"unregistered redirect": {base + url.QueryEscape("https://evil.example/callback"), 400},
		"redirect prefix trick": {base + url.QueryEscape(spaCallback+".evil.example"), 400},
		"redirect with extra":   {base + url.QueryEscape(spaCallback+"?next=https://evil.example"), 400},
		"unknown provider":      {"/v1/oauth/facebook/authorize?app_id=" + appID.String() + "&redirect_uri=" + url.QueryEscape(spaCallback), 404},
		"unknown app":           {"/v1/oauth/google/authorize?app_id=" + uuid.NewString() + "&redirect_uri=" + url.QueryEscape(spaCallback), 400},
		"native app":            {"/v1/oauth/google/authorize?app_id=" + e.newApp("native").String() + "&redirect_uri=" + url.QueryEscape(spaCallback), 400},
	} {
		if res := e.browser().do("GET", tc.path, nil); res.status != tc.want {
			t.Errorf("%s: status %d, want %d (%s)", name, res.status, tc.want, res.body)
		}
	}
}

func TestSocialSignInLinksVerifiedAccounts(t *testing.T) {
	e := newEnv(t)
	e.enableProvider("google")
	appID := e.newApp("spa", spaOrigin)
	owner := e.client()
	email := owner.register(appID) // verified password account
	owner.signIn(appID, email, goodPass)
	userID := owner.expect(200, "GET", "/v1/me", nil).json(t)["id"]

	// AUTH-8: both Google and Og-Auth vouch for the address, so the Google
	// login lands in the same account.
	c := e.browser()
	authURL, state := c.beginOAuth("google", appID)
	q := c.finishOAuth("google", e.idp.approve(t, authURL, idpProfile{Sub: "g-" + email, Email: email, EmailVerified: true}), state)
	if q.Get("og_action") != "signed_in" {
		t.Fatalf("link: %v", q)
	}
	c.csrf = c.expect(200, "GET", "/v1/csrf", nil).json(t)["csrf_token"].(string)
	c.adopt(c.expect(200, "POST", "/v1/token/refresh", nil, noAuth()))
	if got := c.expect(200, "GET", "/v1/me", nil).json(t)["id"]; got != userID {
		t.Fatalf("linked to a different user: %v vs %v", got, userID)
	}
	ids := owner.expect(200, "GET", "/v1/me/identities", nil).json(t)["data"].([]any)
	if len(ids) != 2 {
		t.Fatalf("want password + google identities, got %v", ids)
	}
	// The owner is told, so a link they did not make is noticed.
	e.waitMail(email, "new sign-in method", 0)
}

func TestGitHubSignIn(t *testing.T) {
	e := newEnv(t)
	e.enableProvider("github")
	appID := e.newApp("spa", spaOrigin)
	c := e.browser()
	email := uniqueEmail("octo")

	authURL, state := c.beginOAuth("github", appID)
	if !strings.HasPrefix(authURL, e.idp.srv.URL+"/login/oauth/authorize?") || !strings.Contains(authURL, "user%3Aemail") {
		t.Fatalf("authorization URL: %s", authURL)
	}
	q := c.finishOAuth("github", e.idp.approve(t, authURL, idpProfile{Sub: "gh-" + email, Email: email, EmailVerified: true, Name: "Octo Cat"}), state)
	if q.Get("og_action") != "signed_in" {
		t.Fatalf("redirect query: %v", q)
	}
	c.csrf = c.expect(200, "GET", "/v1/csrf", nil).json(t)["csrf_token"].(string)
	c.adopt(c.expect(200, "POST", "/v1/token/refresh", nil, noAuth()))
	// The primary verified address is used, not just any address on the account.
	if me := c.expect(200, "GET", "/v1/me", nil).json(t); me["email"] != email || me["display_name"] != "Octo Cat" {
		t.Fatalf("/me: %v", me)
	}

	other := e.browser()
	authURL, state = other.beginOAuth("github", appID)
	unverified := uniqueEmail("octo-unverified")
	if q := other.finishOAuth("github", e.idp.approve(t, authURL, idpProfile{Sub: "gh-" + unverified, Email: unverified, EmailVerified: false}), state); q.Get("og_error") != "email_not_verified" {
		t.Fatalf("unverified primary email: %v", q)
	}
}

func TestSocialSignInStillRequiresMFA(t *testing.T) {
	e := newEnv(t)
	e.enableProvider("google")
	appID := e.newApp("spa", spaOrigin)
	email := uniqueEmail("mfa-social")
	profile := idpProfile{Sub: "google-" + email, Email: email, EmailVerified: true}

	c := e.browser()
	authURL, state := c.beginOAuth("google", appID)
	c.finishOAuth("google", e.idp.approve(t, authURL, profile), state)
	c.csrf = c.expect(200, "GET", "/v1/csrf", nil).json(t)["csrf_token"].(string)
	c.adopt(c.expect(200, "POST", "/v1/token/refresh", nil, noAuth()))
	secret, _ := c.enrollTOTP()
	e.advance(time.Minute)

	next := e.browser()
	authURL, state = next.beginOAuth("google", appID)
	q := next.finishOAuth("google", e.idp.approve(t, authURL, profile), state)
	if q.Get("og_action") != "mfa" || q.Get("og_token") == "" || next.cookies()["og_rt"] != nil {
		t.Fatalf("social sign-in skipped the second factor: query=%v cookies=%v", q, next.cookies())
	}
	next.adopt(next.expect(200, "POST", "/v1/mfa/challenge/verify", map[string]any{"mfa_token": q.Get("og_token"), "method": "totp", "code": e.totpCode(secret, e.now())}))
	next.expect(200, "GET", "/v1/me", nil)
}
