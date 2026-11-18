package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// fakes stands in for Og-Auth's token endpoint and the tasks API.
func fakes(t *testing.T) (issuer, api *httptest.Server, tokenCalls *atomic.Int32) {
	t.Helper()
	tokenCalls = &atomic.Int32{}
	issuer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, secret, ok := r.BasicAuth()
		if r.URL.Path != "/oauth2/token" || !ok || id != "worker" || secret != "s3cret" {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("scope") != "tasks:report" {
			http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
			return
		}
		tokenCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"m2m-token","token_type":"Bearer","expires_in":600,"scope":"tasks:report"}`)
	}))
	api = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer m2m-token" {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"status":401,"code":"invalid_token","detail":"bad token"}`)
			return
		}
		_, _ = io.WriteString(w, `{"generated_at":1794312227,"organizations":[{"org_id":"acme","total":3,"done":1}]}`)
	}))
	t.Cleanup(issuer.Close)
	t.Cleanup(api.Close)
	return issuer, api, tokenCalls
}

func TestReportReusesTheToken(t *testing.T) {
	issuer, api, calls := fakes(t)
	w := newWorker(config{Issuer: issuer.URL, ClientID: "worker", ClientSecret: "s3cret", TasksAPI: api.URL}, slog.New(slog.DiscardHandler))

	var out bytes.Buffer
	for range 3 {
		if err := w.report(context.Background(), &out); err != nil {
			t.Fatal(err)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("token endpoint called %d times, want 1 (the token is cached)", n)
	}
	if !strings.Contains(out.String(), "acme") || !strings.Contains(out.String(), "2") {
		t.Errorf("report output missing the organization row:\n%s", out.String())
	}
}

func TestReportSurfacesProblems(t *testing.T) {
	issuer, api, _ := fakes(t)
	w := newWorker(config{Issuer: issuer.URL, ClientID: "worker", ClientSecret: "wrong", TasksAPI: api.URL}, slog.New(slog.DiscardHandler))
	if err := w.report(context.Background(), io.Discard); err == nil || !strings.Contains(err.Error(), "invalid_client") {
		t.Fatalf("err = %v, want the token endpoint's invalid_client", err)
	}
}
