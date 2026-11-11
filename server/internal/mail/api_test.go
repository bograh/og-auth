package mail

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/og-auth/og-auth/server/internal/config"
)

type captured struct {
	path string
	hdr  http.Header
	body map[string]any
}

func fakeProvider(t *testing.T, status int) (*httptest.Server, *captured) {
	t.Helper()
	got := &captured{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		got.path, got.hdr = r.URL.Path, r.Header.Clone()
		_ = json.Unmarshal(raw, &got.body)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"message":"echo dana@example.com secret"}`))
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

var testMsg = Message{To: "dana@example.com", Subject: "Confirm your email", Text: "Your code is 123456", HTML: "<p>Your code is 123456</p>"}

func TestAPISenders(t *testing.T) {
	for _, tc := range []struct {
		provider, path string
		check          func(t *testing.T, c *captured)
	}{
		{config.EmailSendGrid, "/v3/mail/send", func(t *testing.T, c *captured) {
			if c.hdr.Get("Authorization") != "Bearer key-1" || c.body["subject"] != "Confirm your email" ||
				c.body["from"].(map[string]any)["email"] != "no-reply@example.com" || len(c.body["content"].([]any)) != 2 {
				t.Fatalf("sendgrid: %v %v", c.hdr, c.body)
			}
			to := c.body["personalizations"].([]any)[0].(map[string]any)["to"].([]any)[0].(map[string]any)["email"]
			if to != "dana@example.com" {
				t.Fatalf("sendgrid to: %v", to)
			}
		}},
		{config.EmailResend, "/emails", func(t *testing.T, c *captured) {
			if c.hdr.Get("Authorization") != "Bearer key-1" || c.body["to"].([]any)[0] != "dana@example.com" || c.body["html"] != testMsg.HTML {
				t.Fatalf("resend: %v %v", c.hdr, c.body)
			}
		}},
		{config.EmailPostmark, "/email", func(t *testing.T, c *captured) {
			if c.hdr.Get("X-Postmark-Server-Token") != "key-1" || c.body["To"] != "dana@example.com" || c.body["TextBody"] != testMsg.Text {
				t.Fatalf("postmark: %v %v", c.hdr, c.body)
			}
		}},
		{config.EmailSES, "/v2/email/outbound-emails", func(t *testing.T, c *captured) {
			auth := c.hdr.Get("Authorization")
			if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKID/20261111/eu-west-1/ses/aws4_request, SignedHeaders=accept;content-type;host;x-amz-date;x-amz-security-token") ||
				c.hdr.Get("X-Amz-Security-Token") != "session" {
				t.Fatalf("ses auth: %v", c.hdr)
			}
			simple := c.body["Content"].(map[string]any)["Simple"].(map[string]any)
			if c.body["FromEmailAddress"] != "no-reply@example.com" || simple["Subject"].(map[string]any)["Data"] != "Confirm your email" {
				t.Fatalf("ses body: %v", c.body)
			}
		}},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			srv, got := fakeProvider(t, http.StatusAccepted)
			cfg := config.Email{Provider: tc.provider, From: "no-reply@example.com", APIKey: "key-1",
				SES: config.SES{Region: "eu-west-1", AccessKeyID: "AKID", SecretAccessKey: "shh", SessionToken: "session"}}
			a := NewAPI(cfg, srv.URL)
			a.now = func() time.Time { return time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC) }
			if err := a.Send(context.Background(), testMsg); err != nil {
				t.Fatal(err)
			}
			if got.path != tc.path || got.hdr.Get("Content-Type") != "application/json" {
				t.Fatalf("path %s, headers %v", got.path, got.hdr)
			}
			tc.check(t, got)
		})
	}
}

func TestAPISenderErrorsDoNotLeak(t *testing.T) {
	srv, _ := fakeProvider(t, http.StatusUnauthorized)
	err := NewAPI(config.Email{Provider: config.EmailResend, From: "a@example.com", APIKey: "key-secret"}, srv.URL).Send(context.Background(), testMsg)
	if err == nil || !strings.Contains(err.Error(), "resend answered HTTP 401") {
		t.Fatalf("err: %v", err)
	}
	for _, s := range []string{"key-secret", "dana@example.com", "123456"} {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("error leaks %q: %v", s, err)
		}
	}
}

func TestDefaultEndpoints(t *testing.T) {
	if b := NewAPI(config.Email{Provider: config.EmailSES, SES: config.SES{Region: "us-east-2"}}, "").base; b != "https://email.us-east-2.amazonaws.com" {
		t.Fatal(b)
	}
	if b := NewAPI(config.Email{Provider: config.EmailPostmark}, "").base; b != "https://api.postmarkapp.com" {
		t.Fatal(b)
	}
}
