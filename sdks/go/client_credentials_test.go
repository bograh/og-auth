package ogauth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestClientCredentialsCachesTokens(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, secret, _ := r.BasicAuth()
		if r.URL.Path != "/oauth2/token" || r.FormValue("grant_type") != "client_credentials" || id != "client-1" || secret != "s3cret" {
			w.WriteHeader(401)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_client"})
			return
		}
		if r.FormValue("scope") != "invoices:read" {
			t.Errorf("scope = %q", r.FormValue("scope"))
		}
		calls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok-1", "token_type": "Bearer", "expires_in": 600})
	}))
	defer srv.Close()

	cc := &ClientCredentials{Issuer: srv.URL + "/", ClientID: "client-1", ClientSecret: "s3cret", Scopes: []string{"invoices:read"}}
	for range 3 {
		if tok, err := cc.Token(context.Background()); err != nil || tok != "tok-1" {
			t.Fatalf("Token: %q %v", tok, err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("token endpoint called %d times", calls.Load())
	}

	bad := &ClientCredentials{Issuer: srv.URL, ClientID: "client-1", ClientSecret: "wrong"}
	if _, err := bad.Token(context.Background()); err == nil {
		t.Fatal("wrong secret accepted")
	}
}
