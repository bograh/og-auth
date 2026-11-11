package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

const testMasterKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=" // 32 bytes

func envMap(m map[string]string) lookupFunc {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func baseEnv() map[string]string {
	return map[string]string{
		"OGAUTH_MASTER_KEY":        testMasterKey,
		"OGAUTH_SERVER_PUBLIC_URL": "https://auth.example.com",
		"OGAUTH_DATABASE_URL":      "postgres://og:hunter2@db:5432/og",
		"OGAUTH_REDIS_URL":         "redis://redis:6379/0",
	}
}

func writeFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "og-auth.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadDefaultsFromEnvOnly(t *testing.T) {
	cfg, err := load("", envMap(baseEnv()))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Tokens.AccessTTL != 10*time.Minute {
		t.Errorf("access ttl = %v, want 10m", cfg.Tokens.AccessTTL)
	}
	if cfg.Tokens.RefreshTTL != 30*24*time.Hour || cfg.Tokens.SessionAbsoluteTTL != 90*24*time.Hour || cfg.Tokens.SessionIdleTTL != 14*24*time.Hour {
		t.Errorf("unexpected PRD token defaults: %+v", cfg.Tokens)
	}
	if cfg.Tokens.SigningAlg != "EdDSA" || cfg.Env != EnvProduction || cfg.Server.Addr != ":8080" {
		t.Errorf("unexpected defaults: %+v", cfg)
	}
	if got := cfg.Issuer(); got != "https://auth.example.com" {
		t.Errorf("issuer = %q", got)
	}
	key, err := cfg.MasterKeyBytes()
	if err != nil || len(key) != MasterKeySize {
		t.Errorf("master key: len=%d err=%v", len(key), err)
	}
}

func TestEnvOverridesFile(t *testing.T) {
	path := writeFile(t, `
env: development
server:
  addr: ":9000"
  public_url: http://localhost:9000/
database:
  url: postgres://file@db/og
  max_conns: 5
tokens:
  access_ttl: 5m
log:
  level: debug
`)
	env := baseEnv()
	delete(env, "OGAUTH_SERVER_PUBLIC_URL")
	env["OGAUTH_DATABASE_MAX_CONNS"] = "42"
	env["OGAUTH_TOKENS_ACCESS_TTL"] = "15m"
	env["OGAUTH_DATABASE_MIGRATE_ON_BOOT"] = "false"
	env["OGAUTH_LOG_LEVEL"] = "" // set-but-empty must not clobber the file value

	cfg, err := load(path, envMap(env))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Server.Addr != ":9000" {
		t.Errorf("file value lost: addr = %q", cfg.Server.Addr)
	}
	if cfg.Database.MaxConns != 42 || cfg.Tokens.AccessTTL != 15*time.Minute || cfg.Database.MigrateOnBoot {
		t.Errorf("env did not override file: %+v %+v", cfg.Database, cfg.Tokens)
	}
	if cfg.Database.URL.Reveal() != "postgres://og:hunter2@db:5432/og" {
		t.Error("env secret did not override file secret")
	}
	if cfg.Log.Level != "debug" {
		t.Errorf("empty env var clobbered file value: %q", cfg.Log.Level)
	}
	if cfg.Issuer() != "http://localhost:9000" {
		t.Errorf("issuer = %q", cfg.Issuer())
	}
}

func TestUnknownYAMLKeyRejected(t *testing.T) {
	path := writeFile(t, "server:\n  bogus_key: ':1'\n")
	if _, err := load(path, envMap(baseEnv())); err == nil || !strings.Contains(err.Error(), "bogus_key") {
		t.Fatalf("want unknown-field error, got %v", err)
	}
}

func TestEmptyFileIsFine(t *testing.T) {
	if _, err := load(writeFile(t, ""), envMap(baseEnv())); err != nil {
		t.Fatalf("load: %v", err)
	}
}

func TestValidationReportsAllProblems(t *testing.T) {
	_, err := load("", envMap(map[string]string{
		"OGAUTH_MASTER_KEY":         "c2hvcnQ=",
		"OGAUTH_SERVER_PUBLIC_URL":  "http://auth.example.com",
		"OGAUTH_REDIS_URL":          "http://nope",
		"OGAUTH_TOKENS_SIGNING_ALG": "HS256",
	}))
	if err == nil {
		t.Fatal("want error")
	}
	for _, want := range []string{
		"master_key (OGAUTH_MASTER_KEY): must decode to exactly 32 bytes",
		"server.public_url (OGAUTH_SERVER_PUBLIC_URL): must use https in production",
		"database.url (OGAUTH_DATABASE_URL): is required",
		"redis.url (OGAUTH_REDIS_URL)",
		"tokens.signing_alg",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q:\n%v", want, err)
		}
	}
}

func TestBadEnvValueDoesNotEchoValue(t *testing.T) {
	env := baseEnv()
	env["OGAUTH_DATABASE_MAX_CONNS"] = "s3cr3t-looking-value"
	_, err := load("", envMap(env))
	if err == nil || !strings.Contains(err.Error(), "OGAUTH_DATABASE_MAX_CONNS") {
		t.Fatalf("want error naming the variable, got %v", err)
	}
	if strings.Contains(err.Error(), "s3cr3t") {
		t.Errorf("error echoes raw env value: %v", err)
	}
}

// Secrets must never appear through any formatting, logging or encoding path
// (PRD §9.4.3: enforced by redaction and tests).
func TestSecretsNeverLeak(t *testing.T) {
	env := baseEnv()
	env["OGAUTH_EMAIL_SMTP_PASSWORD"] = "smtp-pass-123"
	cfg, err := load("", envMap(env))
	if err != nil {
		t.Fatal(err)
	}
	needles := []string{"hunter2", testMasterKey, "smtp-pass-123", "redis:6379"}

	var logBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("cfg", "cfg", cfg, "db", cfg.Database.URL, "db_struct", cfg.Database)
	slog.New(slog.NewTextHandler(&logBuf, nil)).Info("cfg", "cfg", *cfg, "key", cfg.MasterKey)

	jsonOut, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	yamlOut, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	outputs := map[string]string{
		"slog": logBuf.String(),
		"json": string(jsonOut),
		"yaml": string(yamlOut),
		"%v":   fmt.Sprintf("%v", cfg),
		"%+v":  fmt.Sprintf("%+v", *cfg),
		"%#v":  fmt.Sprintf("%#v", *cfg),
		"%s":   cfg.Database.URL.String(),
		"%q":   fmt.Sprintf("%q", cfg.MasterKey),
		"err":  fmt.Sprint(fmt.Errorf("connect %v: failed", cfg.Database.URL)),
	}
	for name, out := range outputs {
		for _, n := range needles {
			if strings.Contains(out, n) {
				t.Errorf("%s output leaks secret %q: %s", name, n, out)
			}
		}
	}
	if !strings.Contains(outputs["json"], redacted) {
		t.Errorf("expected %s marker in json output", redacted)
	}
	if cfg.Database.URL.Reveal() != env["OGAUTH_DATABASE_URL"] {
		t.Error("Reveal must return the real value")
	}
}

func TestInvalidConfigErrorDoesNotLeakSecrets(t *testing.T) {
	env := baseEnv()
	env["OGAUTH_DATABASE_URL"] = "mysql://root:topsecret@db/og"
	env["OGAUTH_MASTER_KEY"] = "not base64 !!! verysecretkey"
	_, err := load("", envMap(env))
	if err == nil {
		t.Fatal("want error")
	}
	for _, n := range []string{"topsecret", "verysecretkey"} {
		if strings.Contains(err.Error(), n) {
			t.Errorf("validation error leaks %q: %v", n, err)
		}
	}
}

// The shipped example must stay in sync with the Config struct: unknown or
// renamed keys fail here because the loader rejects unknown fields.
func TestExampleConfigParses(t *testing.T) {
	cfg, err := load("../../og-auth.example.yaml", envMap(baseEnv()))
	if err != nil {
		t.Fatalf("og-auth.example.yaml: %v", err)
	}
	def := Default()
	if cfg.Tokens != def.Tokens || cfg.Security != def.Security || cfg.Worker != def.Worker || cfg.Audit != def.Audit || cfg.WebAuthn != def.WebAuthn || cfg.Server.Addr != def.Server.Addr || cfg.Server.MetricsAddr != def.Server.MetricsAddr || cfg.Database.MaxConns != def.Database.MaxConns || cfg.Log != def.Log {
		t.Errorf("example values drifted from defaults:\n got %+v\nwant %+v", cfg.Tokens, def.Tokens)
	}
}

func TestEmailProviders(t *testing.T) {
	for name, tc := range map[string]struct {
		env  map[string]string
		want string // "" means valid
	}{
		"none":             {nil, ""},
		"smtp by host":     {map[string]string{"OGAUTH_EMAIL_SMTP_HOST": "smtp.example.com", "OGAUTH_EMAIL_FROM": "a@example.com"}, ""},
		"smtp no host":     {map[string]string{"OGAUTH_EMAIL_PROVIDER": "smtp", "OGAUTH_EMAIL_FROM": "a@example.com"}, "email.smtp.host"},
		"sendgrid":         {map[string]string{"OGAUTH_EMAIL_PROVIDER": "sendgrid", "OGAUTH_EMAIL_API_KEY": "SG.x", "OGAUTH_EMAIL_FROM": "a@example.com"}, ""},
		"resend no key":    {map[string]string{"OGAUTH_EMAIL_PROVIDER": "resend", "OGAUTH_EMAIL_FROM": "a@example.com"}, "email.api_key"},
		"postmark no from": {map[string]string{"OGAUTH_EMAIL_PROVIDER": "postmark", "OGAUTH_EMAIL_API_KEY": "pm"}, "email.from"},
		"ses": {map[string]string{"OGAUTH_EMAIL_PROVIDER": "ses", "OGAUTH_EMAIL_FROM": "a@example.com", "OGAUTH_EMAIL_SES_REGION": "eu-west-1",
			"OGAUTH_EMAIL_SES_ACCESS_KEY_ID": "AKID", "OGAUTH_EMAIL_SES_SECRET_ACCESS_KEY": "shh"}, ""},
		"ses bad region": {map[string]string{"OGAUTH_EMAIL_PROVIDER": "ses", "OGAUTH_EMAIL_FROM": "a@example.com", "OGAUTH_EMAIL_SES_REGION": "europe",
			"OGAUTH_EMAIL_SES_ACCESS_KEY_ID": "AKID", "OGAUTH_EMAIL_SES_SECRET_ACCESS_KEY": "shh"}, "email.ses.region"},
		"ses no keys": {map[string]string{"OGAUTH_EMAIL_PROVIDER": "ses", "OGAUTH_EMAIL_FROM": "a@example.com", "OGAUTH_EMAIL_SES_REGION": "us-east-1"}, "email.ses"},
		"unknown":     {map[string]string{"OGAUTH_EMAIL_PROVIDER": "mailgun", "OGAUTH_EMAIL_FROM": "a@example.com"}, "email.provider"},
	} {
		t.Run(name, func(t *testing.T) {
			env := baseEnv()
			for k, v := range tc.env {
				env[k] = v
			}
			_, err := load("", envMap(env))
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("want valid: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("want error about %s, got %v", tc.want, err)
			case err != nil && strings.Contains(err.Error(), "shh"):
				t.Fatalf("error leaks the secret: %v", err)
			}
		})
	}
}

func TestSMSProviders(t *testing.T) {
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"vonage":           {map[string]string{"OGAUTH_SMS_PROVIDER": "vonage", "OGAUTH_SMS_FROM": "Acme", "OGAUTH_SMS_VONAGE_API_KEY": "k", "OGAUTH_SMS_VONAGE_API_SECRET": "s"}, ""},
		"vonage no secret": {map[string]string{"OGAUTH_SMS_PROVIDER": "vonage", "OGAUTH_SMS_FROM": "Acme", "OGAUTH_SMS_VONAGE_API_KEY": "k"}, "sms.vonage"},
		"messagebird":      {map[string]string{"OGAUTH_SMS_PROVIDER": "messagebird", "OGAUTH_SMS_FROM": "+15550100000", "OGAUTH_SMS_MESSAGEBIRD_ACCESS_KEY": "live"}, ""},
		"bad sender":       {map[string]string{"OGAUTH_SMS_PROVIDER": "messagebird", "OGAUTH_SMS_FROM": "Way too long sender", "OGAUTH_SMS_MESSAGEBIRD_ACCESS_KEY": "live"}, "sms.from"},
		"twilio name":      {map[string]string{"OGAUTH_SMS_PROVIDER": "twilio", "OGAUTH_SMS_FROM": "Acme", "OGAUTH_SMS_TWILIO_ACCOUNT_SID": "AC1", "OGAUTH_SMS_TWILIO_AUTH_TOKEN": "t"}, "sms.from"},
		"prefixes":         {map[string]string{"OGAUTH_SMS_ALLOWED_PREFIXES": "+233,+44"}, ""},
		"bad prefixes":     {map[string]string{"OGAUTH_SMS_ALLOWED_PREFIXES": "233"}, "sms.allowed_prefixes"},
	} {
		t.Run(name, func(t *testing.T) {
			env := baseEnv()
			for k, v := range tc.env {
				env[k] = v
			}
			_, err := load("", envMap(env))
			if tc.want == "" && err != nil {
				t.Fatalf("want valid: %v", err)
			}
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("want error about %s, got %v", tc.want, err)
			}
		})
	}
}
