// Package logging builds the structured logger and enforces that secrets and
// tokens never reach the logs (PRD §9.4.3).
package logging

import (
	"io"
	"log/slog"
	"regexp"
	"strings"
)

// Redacted replaces any value judged sensitive.
const Redacted = "[REDACTED]"

// sensitiveKeyParts flags an attribute by name. Matching is by substring on
// the lower-cased key, so "refresh_token", "newPassword" and
// "client_secret_hash" are all caught.
var sensitiveKeyParts = []string{
	"password", "passwd", "secret", "token", "authorization", "cookie",
	"api_key", "apikey", "master_key", "private_key", "credential",
	"otp", "recovery_code", "signature", "dsn", "database_url", "redis_url",
}

// sensitiveValue catches secrets logged under an innocent key: JWTs, Og-Auth
// refresh tokens and API keys, bearer credentials, and URLs with userinfo.
var sensitiveValue = regexp.MustCompile(
	`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*` + // JWT
		`|\brt_[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{16,}` + // refresh token
		`|\bogk_[A-Za-z0-9_-]{16,}` + // API key
		`|(?i:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}` + // Authorization header value
		`|[a-z][a-z0-9+.-]*://[^/\s:@]*:[^/\s@]+@`, // scheme://user:pass@
)

// New returns a logger writing to w. format is "json" or "text"; level is
// "debug", "info", "warn" or "error".
func New(w io.Writer, level, format string) *slog.Logger {
	opts := &slog.HandlerOptions{Level: parseLevel(level), ReplaceAttr: redact}
	if format == "text" {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}

func parseLevel(level string) slog.Level {
	switch strings.ToLower(level) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// redact is the slog ReplaceAttr hook. slog calls it for every leaf
// attribute, including those nested in groups.
func redact(_ []string, a slog.Attr) slog.Attr {
	if a.Key == slog.TimeKey || a.Key == slog.LevelKey || a.Key == slog.SourceKey {
		return a
	}
	if a.Key != slog.MessageKey && isSensitiveKey(a.Key) {
		return slog.String(a.Key, Redacted)
	}
	a.Value = a.Value.Resolve()
	switch a.Value.Kind() {
	case slog.KindString:
		if s := a.Value.String(); sensitiveValue.MatchString(s) {
			a.Value = slog.StringValue(sensitiveValue.ReplaceAllString(s, Redacted))
		}
	case slog.KindAny:
		// Errors and Stringers are the common carriers of leaked secrets
		// (for example a driver error that embeds a connection string).
		var s string
		switch v := a.Value.Any().(type) {
		case error:
			s = v.Error()
		case interface{ String() string }:
			s = v.String()
		default:
			return a
		}
		if sensitiveValue.MatchString(s) {
			a.Value = slog.StringValue(sensitiveValue.ReplaceAllString(s, Redacted))
		}
	}
	return a
}

func isSensitiveKey(key string) bool {
	k := strings.ToLower(key)
	for _, part := range sensitiveKeyParts {
		if strings.Contains(k, part) {
			return true
		}
	}
	return false
}
