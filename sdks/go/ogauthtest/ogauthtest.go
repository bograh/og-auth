// Package ogauthtest is a stand-in Og-Auth server for testing code that
// uses the SDK: it publishes signing keys and mints access tokens, so your
// handlers can be exercised without a real Og-Auth.
//
//	srv := ogauthtest.NewServer(t)
//	v := srv.Verifier(t) // or ogauth.NewVerifier with srv.URL and srv.AppID
//	token := srv.Token(ogauthtest.Claims{Subject: "user_1", Roles: []string{"admin"}})
package ogauthtest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	ogauth "github.com/og-auth/og-auth-go"
)

// DefaultAppID is the audience tokens are minted for unless overridden.
const DefaultAppID = "00000000-0000-7000-8000-0000000000aa"

// Server is a fake Og-Auth issuer.
type Server struct {
	// URL is the issuer to configure the Verifier with.
	URL string
	// AppID is the audience of minted tokens.
	AppID string
	srv   *httptest.Server
	key   ed25519.PrivateKey
}

// NewServer starts a fake issuer, closed when the test ends.
func NewServer(t testing.TB) *Server {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{AppID: DefaultAppID, key: priv}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "OKP", "crv": "Ed25519", "kid": "test-key", "alg": "EdDSA", "use": "sig",
			"x": base64.RawURLEncoding.EncodeToString(pub),
		}}})
	})
	s.srv = httptest.NewServer(mux)
	s.URL = s.srv.URL
	t.Cleanup(s.srv.Close)
	return s
}

// Verifier returns a standard-mode verifier for this server.
func (s *Server) Verifier(t testing.TB) *ogauth.Verifier {
	t.Helper()
	v, err := ogauth.NewVerifier(context.Background(), ogauth.Config{Issuer: s.URL, Audience: s.AppID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	return v
}

// Claims are the claims of a minted token. Zero values get defaults.
type Claims struct {
	Subject     string
	SessionID   string
	Audience    string
	AMR         []string
	ACR         string
	Roles       []string
	Permissions []string
	OrgID       string
	ActorID     string
	ProjectID   string
	// Custom are extra claims, as a pre_token hook would add.
	Custom    map[string]any
	IssuedAt  time.Time
	ExpiresAt time.Time
	AuthTime  time.Time
}

// Token mints a signed access token.
func (s *Server) Token(c Claims) string {
	now := time.Now()
	if c.Subject == "" {
		c.Subject = "user_test"
	}
	if c.SessionID == "" {
		c.SessionID = "sess_test"
	}
	if c.Audience == "" {
		c.Audience = s.AppID
	}
	if len(c.AMR) == 0 {
		c.AMR = []string{"pwd"}
	}
	if c.IssuedAt.IsZero() {
		c.IssuedAt = now
	}
	if c.ExpiresAt.IsZero() {
		c.ExpiresAt = now.Add(10 * time.Minute)
	}
	if c.AuthTime.IsZero() {
		c.AuthTime = c.IssuedAt
	}
	claims := map[string]any{
		"iss": s.URL, "sub": c.Subject, "aud": []string{c.Audience}, "sid": c.SessionID, "jti": "jti_" + c.SessionID,
		"iat": c.IssuedAt.Unix(), "exp": c.ExpiresAt.Unix(), "auth_time": c.AuthTime.Unix(), "amr": c.AMR,
	}
	for k, v := range map[string]any{"acr": c.ACR, "org_id": c.OrgID, "pid": c.ProjectID} {
		if v != "" {
			claims[k] = v
		}
	}
	if len(c.Roles) > 0 {
		claims["roles"] = c.Roles
	}
	if len(c.Permissions) > 0 {
		claims["perms"] = c.Permissions
	}
	if c.ActorID != "" {
		claims["act"] = map[string]string{"sub": c.ActorID}
	}
	for k, v := range c.Custom {
		if _, set := claims[k]; !set {
			claims[k] = v
		}
	}
	header, _ := json.Marshal(map[string]string{"alg": "EdDSA", "kid": "test-key", "typ": "at+jwt"})
	payload, _ := json.Marshal(claims)
	signed := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	return signed + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, []byte(signed)))
}
