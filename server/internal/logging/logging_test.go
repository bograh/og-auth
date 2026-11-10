package logging

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"testing"
)

const (
	jwt     = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ1c2VyXzEyMyJ9.c2lnbmF0dXJlLWJ5dGVzLWhlcmU"
	refresh = "rt_0192f0c4a1b2.Zm9vYmFyYmF6cXV4c2VjcmV0dmFsdWU"
	apiKey  = "ogk_live1234_c2VjcmV0c2VjcmV0c2VjcmV0"
)

func TestRedaction(t *testing.T) {
	dsn, _ := url.Parse("postgres://og:hunter2@db:5432/og")
	cases := []struct {
		name  string
		attrs []any
		leaks []string
	}{
		{"sensitive keys", []any{
			"password", "pw-plain", "new_password", "pw-new", "refresh_token", "tok-plain",
			"Authorization", "auth-plain", "client_secret", "cs-plain", "api_key", "key-plain",
			"master_key", "mk-plain", "cookie", "ck-plain", "otp_code", "123456",
		}, []string{"pw-plain", "pw-new", "tok-plain", "auth-plain", "cs-plain", "key-plain", "mk-plain", "ck-plain", "123456"}},
		{"jwt under innocent key", []any{"value", jwt}, []string{jwt}},
		{"refresh token in sentence", []any{"detail", "client sent " + refresh + " twice"}, []string{refresh}},
		{"api key", []any{"note", apiKey}, []string{apiKey}},
		{"bearer header value", []any{"header", "Bearer abcdefghijklmnop"}, []string{"abcdefghijklmnop"}},
		{"dsn string", []any{"target", "postgres://og:hunter2@db:5432/og"}, []string{"hunter2"}},
		{"error embedding dsn", []any{"err", fmt.Errorf("dial postgres://og:hunter2@db/og: refused")}, []string{"hunter2"}},
		{"wrapped error with jwt", []any{"err", fmt.Errorf("verify: %w", errors.New("bad token "+jwt))}, []string{jwt}},
		{"stringer (url.URL)", []any{"url", dsn}, []string{"hunter2"}},
		{"nested group", []any{slog.Group("req", slog.String("set_cookie", "sess=abc123secret"), slog.String("body", jwt))}, []string{"abc123secret", jwt}},
		{"logger.With group", []any{slog.Group("a", slog.Group("b", slog.String("token", "deep-secret")))}, []string{"deep-secret"}},
	}
	for _, format := range []string{"json", "text"} {
		for _, tc := range cases {
			t.Run(format+"/"+tc.name, func(t *testing.T) {
				var buf bytes.Buffer
				New(&buf, "debug", format).Info("event", tc.attrs...)
				out := buf.String()
				for _, leak := range tc.leaks {
					if strings.Contains(out, leak) {
						t.Errorf("log leaks %q:\n%s", leak, out)
					}
				}
				if !strings.Contains(out, Redacted) {
					t.Errorf("expected %s marker:\n%s", Redacted, out)
				}
			})
		}
	}
}

func TestOrdinaryValuesAreUntouched(t *testing.T) {
	var buf bytes.Buffer
	New(&buf, "info", "json").Info("request",
		"method", "POST", "route", "/v1/token/refresh", "status", 200,
		"request_id", "0192f0c4-a1b2-7c3d-8e4f-5a6b7c8d9e0f", "user_id", "0192f0c4-0000-7000-8000-000000000001",
		"url", "https://auth.example.com/v1/me", "err", errors.New("context deadline exceeded"))
	out := buf.String()
	for _, want := range []string{`"route":"/v1/token/refresh"`, `"status":200`, `0192f0c4-a1b2-7c3d-8e4f-5a6b7c8d9e0f`, "https://auth.example.com/v1/me", "context deadline exceeded"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %s", want, out)
		}
	}
	if strings.Contains(out, Redacted) {
		t.Errorf("over-redaction: %s", out)
	}
}

func TestLevels(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, "warn", "json")
	l.Info("hidden")
	l.Warn("shown")
	if out := buf.String(); strings.Contains(out, "hidden") || !strings.Contains(out, "shown") {
		t.Errorf("level filtering wrong: %s", out)
	}
}
