// Package config loads Og-Auth configuration from a YAML file with
// OGAUTH_* environment variable overrides, and validates it on startup.
package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// EnvPrefix is prepended to every environment variable override. A field at
// YAML path "database.max_conns" is overridden by OGAUTH_DATABASE_MAX_CONNS.
const EnvPrefix = "OGAUTH"

// MasterKeySize is the required length in bytes of the decoded master key.
const MasterKeySize = 32

// Environment names.
const (
	EnvDevelopment = "development"
	EnvProduction  = "production"
)

// Config is the complete server configuration.
type Config struct {
	// Env is "development" or "production". Production enforces HTTPS.
	Env string `yaml:"env"`
	// MasterKey is the base64-encoded 32-byte key-encryption key used for
	// envelope encryption of secrets at rest (SEC-12).
	MasterKey Secret   `yaml:"master_key"`
	Server    Server   `yaml:"server"`
	Database  Database `yaml:"database"`
	Redis     Redis    `yaml:"redis"`
	Tokens    Tokens   `yaml:"tokens"`
	Security  Security `yaml:"security"`
	Worker    Worker   `yaml:"worker"`
	Audit     Audit    `yaml:"audit"`
	WebAuthn  WebAuthn `yaml:"webauthn"`
	Email     Email    `yaml:"email"`
	SMS       SMS      `yaml:"sms"`
	Log       Log      `yaml:"log"`
	OTel      OTel     `yaml:"otel"`
	Geo       Geo      `yaml:"geo"`
	SaaS      SaaS     `yaml:"saas"`
}

// SaaS turns on hosted mode: anyone can sign up on the dashboard, create a
// workspace, and run their own projects in it, within their plan.
type SaaS struct {
	Enabled bool `yaml:"enabled"`
	// MaxWorkspacesPerUser caps how many workspaces one account can create,
	// against sign-up abuse. Invitations to others' workspaces don't count.
	MaxWorkspacesPerUser int `yaml:"max_workspaces_per_user"`
	// Stripe sells the Pro plan. Billing is on when SecretKey is set.
	Stripe Stripe `yaml:"stripe"`
}

// Stripe configures billing for hosted mode (docs/billing.md).
type Stripe struct {
	// SecretKey is the Stripe secret (or restricted) API key.
	SecretKey Secret `yaml:"secret_key"`
	// WebhookSecret is the webhook endpoint's signing secret (whsec_...).
	WebhookSecret Secret `yaml:"webhook_secret"`
	// ProPriceID is the recurring price that Checkout sells for Pro.
	ProPriceID string `yaml:"pro_price_id"`
	// APIBase overrides https://api.stripe.com (tests).
	APIBase string `yaml:"api_base"`
}

// BillingEnabled reports whether workspaces can buy plans through Stripe.
func (s SaaS) BillingEnabled() bool { return !s.Stripe.SecretKey.IsZero() }

// Geo configures approximate session locations (SES-1, §9.5.2).
type Geo struct {
	// DatabasePath is a MaxMind GeoLite2-City or GeoIP2-City .mmdb file.
	// Empty records no locations. Lookups never leave the server.
	DatabasePath string `yaml:"database_path"`
	// IPRetention clears a session's IP address and location once it has
	// been unused this long. 0 keeps them for the session's lifetime.
	IPRetention time.Duration `yaml:"ip_retention"`
}

// OTel configures OpenTelemetry tracing (§9.4.2). Tracing is off unless
// Endpoint is set. Spans never carry tokens, cookies, request bodies,
// query strings or SQL parameters.
type OTel struct {
	// Endpoint is the OTLP/HTTP traces URL, e.g.
	// https://otel-collector:4318/v1/traces.
	Endpoint string `yaml:"endpoint"`
	// Headers are sent with every export, as "key=value,key2=value2"
	// (e.g. a vendor API key). Secret.
	Headers Secret `yaml:"headers"`
	// SamplePercent is the share of new traces recorded, 0–100. Requests
	// that arrive with a sampled trace context are always recorded.
	SamplePercent int `yaml:"sample_percent"`
	// ServiceName defaults to og-auth.
	ServiceName string `yaml:"service_name"`
}

var awsRegion = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)

var (
	senderID  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ]{0,10}$`)
	smsPrefix = regexp.MustCompile(`^\+[1-9][0-9]{0,6}$`)
)

var e164 = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)

// SMS configures text messages for one-time sign-in codes (AUTH-5).
type SMS struct {
	// Provider is "" (no SMS), "twilio", "vonage" or "messagebird".
	Provider string `yaml:"provider"`
	// From is the sending number, in E.164 form, or for Vonage and
	// MessageBird an alphanumeric sender ID where the country allows one.
	From string `yaml:"from"`
	// AllowedPrefixes limits texts to these calling codes, comma-separated,
	// such as "+233,+44". Empty allows every country.
	AllowedPrefixes string      `yaml:"allowed_prefixes"`
	Twilio          Twilio      `yaml:"twilio"`
	Vonage          Vonage      `yaml:"vonage"`
	MessageBird     MessageBird `yaml:"messagebird"`
}

// Vonage configures the Vonage (Nexmo) SMS provider.
type Vonage struct {
	APIKey    string `yaml:"api_key"`
	APISecret Secret `yaml:"api_secret"`
	// BaseURL overrides https://rest.nexmo.com (tests).
	BaseURL string `yaml:"base_url"`
}

// MessageBird configures the MessageBird (Bird) SMS provider.
type MessageBird struct {
	AccessKey Secret `yaml:"access_key"`
	// BaseURL overrides https://rest.messagebird.com (tests).
	BaseURL string `yaml:"base_url"`
}

// SMSPrefixes are the allowed calling-code prefixes.
func (s SMS) SMSPrefixes() []string {
	var out []string
	for _, p := range strings.Split(s.AllowedPrefixes, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Twilio configures the Twilio SMS provider.
type Twilio struct {
	AccountSID string `yaml:"account_sid"`
	AuthToken  Secret `yaml:"auth_token"`
	// BaseURL overrides https://api.twilio.com (tests).
	BaseURL string `yaml:"base_url"`
}

// Security configures password hashing, breach checks, cookies and proxies.
type Security struct {
	// BreachCheck is "hibp" (Have I Been Pwned k-anonymity API) or "off".
	BreachCheck string `yaml:"breach_check"`
	Argon2      Argon2 `yaml:"argon2"`
	// CookieSameSite is "lax" or "strict" (SEC-7).
	CookieSameSite string `yaml:"cookie_same_site"`
	// RefreshGrace is how long a just-rotated refresh token may be retried
	// once, to tolerate concurrent tabs and network races (§6.3).
	RefreshGrace time.Duration `yaml:"refresh_grace"`
	// TrustedProxies is a comma-separated list of CIDRs whose
	// X-Forwarded-For header is trusted for the client IP. Empty: trust none.
	TrustedProxies string `yaml:"trusted_proxies"`
	// AutoLinkVerifiedEmail links a social sign-in to an existing account
	// with the same address, when both the provider and Og-Auth have
	// verified it (AUTH-8). Off: such sign-ins are refused.
	AutoLinkVerifiedEmail bool `yaml:"auto_link_verified_email"`
	// NewDeviceAlerts emails users when they sign in from a device and
	// network not seen before (NTF-3).
	NewDeviceAlerts bool `yaml:"new_device_alerts"`
	// WebhookAllowPrivate lets webhooks reach private, loopback and
	// link-local addresses. Never enable in production: it lets anyone who
	// can create a webhook probe your internal network.
	WebhookAllowPrivate bool `yaml:"webhook_allow_private"`
}

// Audit configures the audit log.
type Audit struct {
	// Retention is how long audit events are kept (AUD-3). 0 keeps them forever.
	Retention time.Duration `yaml:"retention"`
	// StreamInterval is how often events are sent to SIEM sinks (AUD-4).
	StreamInterval time.Duration `yaml:"stream_interval"`
	// StreamLag is how old an event must be before it is sent, so events
	// committed out of order are never skipped.
	StreamLag time.Duration `yaml:"stream_lag"`
	// S3InstanceCredentials lets S3 sinks without keys use the server's own
	// AWS credentials (an instance or pod IAM role, or the AWS_* variables).
	// Off by default: every project's admins could then write with that
	// role, so limit the role's policy to the audit buckets.
	S3InstanceCredentials bool `yaml:"s3_instance_credentials"`
}

// WebAuthn configures passkeys (AUTH-9).
type WebAuthn struct {
	// RPID is the relying-party ID: a domain that the auth server and every
	// app using passkeys share, e.g. "example.com" when the server is
	// auth.example.com and the app is app.example.com. Defaults to the
	// public URL's host.
	RPID string `yaml:"rp_id"`
	// RPName is shown by the browser when creating a passkey.
	RPName string `yaml:"rp_name"`
}

// Argon2 holds the argon2id cost parameters (SEC-1).
type Argon2 struct {
	MemoryKiB   int `yaml:"memory_kib"`
	Iterations  int `yaml:"iterations"`
	Parallelism int `yaml:"parallelism"`
}

// Worker configures background jobs (email delivery, cleanup).
type Worker struct {
	// Enabled runs the job worker inside `og-auth serve`. Disable it when
	// running `og-auth worker` as a separate process.
	Enabled bool `yaml:"enabled"`
}

// Server configures the HTTP listener.
type Server struct {
	Addr string `yaml:"addr"`
	// MetricsAddr serves Prometheus metrics at /metrics on a separate,
	// internal-only listener. Empty disables it.
	MetricsAddr string `yaml:"metrics_addr"`
	// PublicURL is the externally reachable base URL; it is the token issuer.
	PublicURL string `yaml:"public_url"`
	// LandingPage shows the product landing page at /. Off by default: a
	// self-hosted deployment usually has no use for it.
	LandingPage     bool          `yaml:"landing_page"`
	ReadTimeout     time.Duration `yaml:"read_timeout"`
	WriteTimeout    time.Duration `yaml:"write_timeout"`
	IdleTimeout     time.Duration `yaml:"idle_timeout"`
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`
}

// Database configures PostgreSQL.
type Database struct {
	URL           Secret `yaml:"url"`
	MaxConns      int    `yaml:"max_conns"`
	MigrateOnBoot bool   `yaml:"migrate_on_boot"`
}

// Redis configures the cache / fan-out layer.
type Redis struct {
	URL Secret `yaml:"url"`
}

// Tokens configures token lifetimes and signing (PRD §6.3, SEC-11).
type Tokens struct {
	AccessTTL           time.Duration `yaml:"access_ttl"`
	RefreshTTL          time.Duration `yaml:"refresh_ttl"`
	SessionAbsoluteTTL  time.Duration `yaml:"session_absolute_ttl"`
	SessionIdleTTL      time.Duration `yaml:"session_idle_ttl"`
	SigningAlg          string        `yaml:"signing_alg"`
	KeyRotationInterval time.Duration `yaml:"key_rotation_interval"`
}

// Email providers (NTF-1).
const (
	EmailSMTP     = "smtp"
	EmailSES      = "ses"
	EmailSendGrid = "sendgrid"
	EmailResend   = "resend"
	EmailPostmark = "postmark"
)

// Email configures outbound mail.
type Email struct {
	From string `yaml:"from"`
	// Provider is smtp, ses, sendgrid, resend or postmark. Empty means smtp
	// when smtp.host is set, and no email otherwise.
	Provider string `yaml:"provider"`
	// TemplatesDir optionally holds files that override the built-in email
	// templates: <kind>.subject.txt, <kind>.txt and <kind>.html.
	TemplatesDir string `yaml:"templates_dir"`
	SMTP         SMTP   `yaml:"smtp"`
	// APIKey authenticates to SendGrid, Resend or Postmark (the server
	// token).
	APIKey Secret `yaml:"api_key"`
	SES    SES    `yaml:"ses"`
}

// SES configures Amazon SES's v2 HTTP API.
type SES struct {
	Region          string `yaml:"region"`
	AccessKeyID     string `yaml:"access_key_id"`
	SecretAccessKey Secret `yaml:"secret_access_key"`
	// SessionToken is set for temporary credentials.
	SessionToken Secret `yaml:"session_token"`
}

// EmailProvider is the provider in use, or "" when email is off.
func (e Email) EmailProvider() string {
	if e.Provider == "" && e.SMTP.Host != "" {
		return EmailSMTP
	}
	return e.Provider
}

// SMTP configures the SMTP email provider (NTF-1).
type SMTP struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password Secret `yaml:"password"`
	// TLS is "none", "starttls" or "tls".
	TLS string `yaml:"tls"`
}

// Log configures structured logging.
type Log struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
}

// Default returns the configuration defaults from the PRD.
func Default() Config {
	return Config{
		Env: EnvProduction,
		Server: Server{
			Addr:            ":8080",
			MetricsAddr:     ":9090",
			ReadTimeout:     15 * time.Second,
			WriteTimeout:    30 * time.Second,
			IdleTimeout:     2 * time.Minute,
			ShutdownTimeout: 20 * time.Second,
		},
		Database: Database{MaxConns: 20, MigrateOnBoot: true},
		SaaS:     SaaS{MaxWorkspacesPerUser: 3, Stripe: Stripe{APIBase: "https://api.stripe.com"}},
		Tokens: Tokens{
			AccessTTL:           10 * time.Minute,
			RefreshTTL:          30 * 24 * time.Hour,
			SessionAbsoluteTTL:  90 * 24 * time.Hour,
			SessionIdleTTL:      14 * 24 * time.Hour,
			SigningAlg:          "EdDSA",
			KeyRotationInterval: 90 * 24 * time.Hour,
		},
		Security: Security{
			BreachCheck:    "hibp",
			Argon2:         Argon2{MemoryKiB: 64 * 1024, Iterations: 3, Parallelism: 2},
			CookieSameSite: "lax",
			RefreshGrace:   10 * time.Second,

			AutoLinkVerifiedEmail: true,
			NewDeviceAlerts:       true,
		},
		Audit:    Audit{Retention: 365 * 24 * time.Hour, StreamInterval: 30 * time.Second, StreamLag: 30 * time.Second},
		OTel:     OTel{SamplePercent: 100, ServiceName: "og-auth"},
		WebAuthn: WebAuthn{RPName: "Og-Auth"},
		Worker:   Worker{Enabled: true},
		Email:    Email{SMTP: SMTP{Port: 587, TLS: "starttls"}},
		Log:      Log{Level: "info", Format: "json"},
	}
}

// Load builds the configuration: defaults, then the YAML file at path (if
// path is non-empty), then OGAUTH_* environment overrides, then validation.
func Load(path string) (*Config, error) {
	return load(path, os.LookupEnv)
}

func load(path string, lookup lookupFunc) (*Config, error) {
	cfg := Default()

	if path != "" {
		raw, err := os.ReadFile(path) //nolint:gosec // operator-supplied config path
		if err != nil {
			return nil, fmt.Errorf("config: read %s: %w", path, err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true) // typos in keys are errors, not silent no-ops
		if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("config: parse %s: %w", path, err)
		}
	}

	if err := applyEnv(&cfg, lookup); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks the whole configuration and reports every problem at once.
// Error messages name the YAML path and env var but never echo secret values.
func (c *Config) Validate() error {
	var errs []error
	fail := func(path, format string, args ...any) {
		errs = append(errs, fmt.Errorf("%s (%s): %s", path, envName(path), fmt.Sprintf(format, args...)))
	}

	if c.Env != EnvDevelopment && c.Env != EnvProduction {
		fail("env", "must be %q or %q", EnvDevelopment, EnvProduction)
	}

	switch key, err := c.MasterKeyBytes(); {
	case c.MasterKey.IsZero():
		fail("master_key", "is required; generate one with `openssl rand -base64 32`")
	case err != nil:
		fail("master_key", "must be valid base64")
	case len(key) != MasterKeySize:
		fail("master_key", "must decode to exactly %d bytes, got %d", MasterKeySize, len(key))
	}

	if c.Server.Addr == "" {
		fail("server.addr", "is required")
	}
	if c.OTel.Endpoint != "" {
		if u, err := url.Parse(c.OTel.Endpoint); err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
			fail("otel.endpoint", "must be an http(s) URL without credentials (put them in otel.headers)")
		}
	}
	if c.Geo.IPRetention < 0 {
		fail("geo.ip_retention", "must not be negative")
	}
	if c.SaaS.MaxWorkspacesPerUser < 1 {
		fail("saas.max_workspaces_per_user", "must be at least 1")
	}
	if c.SaaS.BillingEnabled() {
		if !c.SaaS.Enabled {
			fail("saas.stripe.secret_key", "billing needs hosted mode: set saas.enabled too")
		}
		if c.SaaS.Stripe.WebhookSecret.IsZero() {
			fail("saas.stripe.webhook_secret", "is required when saas.stripe.secret_key is set")
		}
		if c.SaaS.Stripe.ProPriceID == "" {
			fail("saas.stripe.pro_price_id", "is required when saas.stripe.secret_key is set")
		}
		switch u, err := url.Parse(c.SaaS.Stripe.APIBase); {
		case err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "":
			fail("saas.stripe.api_base", "must be an absolute http(s) URL")
		case c.Env == EnvProduction && u.Scheme != "https":
			fail("saas.stripe.api_base", "must use https in production")
		}
	}
	if c.OTel.SamplePercent < 0 || c.OTel.SamplePercent > 100 {
		fail("otel.sample_percent", "must be between 0 and 100")
	}
	switch u, err := url.Parse(c.Server.PublicURL); {
	case c.Server.PublicURL == "":
		fail("server.public_url", "is required (the externally reachable base URL, used as the token issuer)")
	case err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https"):
		fail("server.public_url", "must be an absolute http(s) URL")
	case u.RawQuery != "" || u.Fragment != "" || u.User != nil:
		fail("server.public_url", "must not contain credentials, a query string or a fragment")
	case c.Env == EnvProduction && u.Scheme != "https":
		fail("server.public_url", "must use https in production (SEC-13)")
	}
	for path, d := range map[string]time.Duration{
		"server.read_timeout":     c.Server.ReadTimeout,
		"server.write_timeout":    c.Server.WriteTimeout,
		"server.idle_timeout":     c.Server.IdleTimeout,
		"server.shutdown_timeout": c.Server.ShutdownTimeout,
	} {
		if d <= 0 {
			fail(path, "must be positive")
		}
	}

	if c.Database.URL.IsZero() {
		fail("database.url", "is required")
	} else if u, err := url.Parse(c.Database.URL.Reveal()); err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		fail("database.url", "must be a postgres:// URL")
	}
	if c.Database.MaxConns < 1 {
		fail("database.max_conns", "must be at least 1")
	}

	if c.Redis.URL.IsZero() {
		fail("redis.url", "is required")
	} else if u, err := url.Parse(c.Redis.URL.Reveal()); err != nil || (u.Scheme != "redis" && u.Scheme != "rediss") {
		fail("redis.url", "must be a redis:// or rediss:// URL")
	}

	t := c.Tokens
	if t.AccessTTL < time.Minute || t.AccessTTL > time.Hour {
		fail("tokens.access_ttl", "must be between 1m and 1h")
	}
	if t.RefreshTTL <= t.AccessTTL {
		fail("tokens.refresh_ttl", "must be longer than tokens.access_ttl")
	}
	if t.SessionIdleTTL <= 0 {
		fail("tokens.session_idle_ttl", "must be positive")
	}
	if t.SessionAbsoluteTTL < t.SessionIdleTTL {
		fail("tokens.session_absolute_ttl", "must be at least tokens.session_idle_ttl")
	}
	if t.SigningAlg != "EdDSA" && t.SigningAlg != "ES256" {
		fail("tokens.signing_alg", `must be "EdDSA" or "ES256"`)
	}
	if t.KeyRotationInterval < 24*time.Hour {
		fail("tokens.key_rotation_interval", "must be at least 24h")
	}

	sec := c.Security
	if sec.BreachCheck != "hibp" && sec.BreachCheck != "off" {
		fail("security.breach_check", `must be "hibp" or "off"`)
	}
	if sec.Argon2.Parallelism < 1 || sec.Argon2.Parallelism > 16 {
		fail("security.argon2.parallelism", "must be between 1 and 16")
	}
	if sec.Argon2.Iterations < 1 || sec.Argon2.Iterations > 20 {
		fail("security.argon2.iterations", "must be between 1 and 20")
	}
	if minMem := 19 * 1024; sec.Argon2.MemoryKiB < minMem && c.Env == EnvProduction {
		fail("security.argon2.memory_kib", "must be at least %d (19 MiB) in production", minMem)
	} else if sec.Argon2.MemoryKiB < 8*max(sec.Argon2.Parallelism, 1) || sec.Argon2.MemoryKiB > 1<<21 {
		fail("security.argon2.memory_kib", "is out of range")
	}
	if sec.CookieSameSite != "lax" && sec.CookieSameSite != "strict" {
		fail("security.cookie_same_site", `must be "lax" or "strict"`)
	}
	if sec.RefreshGrace < 0 || sec.RefreshGrace > time.Minute {
		fail("security.refresh_grace", "must be between 0s and 1m")
	}
	if _, err := c.TrustedProxyPrefixes(); err != nil {
		fail("security.trusted_proxies", "must be a comma-separated list of CIDRs such as 10.0.0.0/8")
	}

	if c.Security.WebhookAllowPrivate && c.Env == EnvProduction {
		fail("security.webhook_allow_private", "must not be enabled in production")
	}
	switch c.SMS.Provider {
	case "":
	case "twilio":
		if c.SMS.Twilio.AccountSID == "" || c.SMS.Twilio.AuthToken.IsZero() {
			fail("sms.twilio", "account_sid and auth_token (OGAUTH_SMS_TWILIO_AUTH_TOKEN) are required")
		}
		if !e164.MatchString(c.SMS.From) {
			fail("sms.from", "must be the sending number in E.164 form, e.g. +15550100000")
		}
	case "vonage", "messagebird":
		if c.SMS.Provider == "vonage" && (c.SMS.Vonage.APIKey == "" || c.SMS.Vonage.APISecret.IsZero()) {
			fail("sms.vonage", "api_key and api_secret (OGAUTH_SMS_VONAGE_API_SECRET) are required")
		}
		if c.SMS.Provider == "messagebird" && c.SMS.MessageBird.AccessKey.IsZero() {
			fail("sms.messagebird", "access_key (OGAUTH_SMS_MESSAGEBIRD_ACCESS_KEY) is required")
		}
		if !e164.MatchString(c.SMS.From) && !senderID.MatchString(c.SMS.From) {
			fail("sms.from", "must be a number in E.164 form or an alphanumeric sender ID of up to 11 characters")
		}
	default:
		fail("sms.provider", "must be empty, twilio, vonage or messagebird")
	}
	for _, p := range c.SMS.SMSPrefixes() {
		if !smsPrefix.MatchString(p) {
			fail("sms.allowed_prefixes", "must be calling codes such as +233,+44")
			break
		}
	}
	if c.Audit.Retention != 0 && c.Audit.Retention < 24*time.Hour {
		fail("audit.retention", "must be 0 (keep forever) or at least 24h")
	}
	if c.WebAuthn.RPID != "" {
		host := ""
		if u, err := url.Parse(c.Server.PublicURL); err == nil {
			host = u.Hostname()
		}
		if host != c.WebAuthn.RPID && !strings.HasSuffix(host, "."+c.WebAuthn.RPID) {
			fail("webauthn.rp_id", "must be the public URL's host or a parent domain of it")
		}
	}

	switch p := c.Email.EmailProvider(); p {
	case "":
	case EmailSMTP:
		if c.Email.SMTP.Host == "" {
			fail("email.smtp.host", "is required for the smtp provider")
		}
		if c.Email.SMTP.Port < 1 || c.Email.SMTP.Port > 65535 {
			fail("email.smtp.port", "must be between 1 and 65535")
		}
	case EmailSendGrid, EmailResend, EmailPostmark:
		if c.Email.APIKey.IsZero() {
			fail("email.api_key", "is required for the %s provider", p)
		}
	case EmailSES:
		if !awsRegion.MatchString(c.Email.SES.Region) {
			fail("email.ses.region", "must be an AWS region such as eu-west-1")
		}
		if c.Email.SES.AccessKeyID == "" || c.Email.SES.SecretAccessKey.IsZero() {
			fail("email.ses", "access_key_id and secret_access_key (OGAUTH_EMAIL_SES_SECRET_ACCESS_KEY) are required")
		}
	default:
		fail("email.provider", "must be smtp, ses, sendgrid, resend or postmark")
	}
	if c.Email.EmailProvider() != "" && c.Email.From == "" {
		fail("email.from", "is required when an email provider is configured")
	}
	switch c.Email.SMTP.TLS {
	case "none", "starttls", "tls":
	default:
		fail("email.smtp.tls", `must be "none", "starttls" or "tls"`)
	}

	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		fail("log.level", `must be "debug", "info", "warn" or "error"`)
	}
	if c.Log.Format != "json" && c.Log.Format != "text" {
		fail("log.format", `must be "json" or "text"`)
	}

	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("invalid configuration:\n  - %w", joinErrs(errs))
}

// MasterKeyBytes decodes the master key. Standard and URL-safe base64, with
// or without padding, are accepted.
func (c *Config) MasterKeyBytes() ([]byte, error) {
	raw := strings.TrimSpace(c.MasterKey.Reveal())
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(raw); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("config: master_key is not valid base64")
}

// TrustedProxyPrefixes parses security.trusted_proxies.
func (c *Config) TrustedProxyPrefixes() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(c.Security.TrustedProxies, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// RPID returns the WebAuthn relying-party ID.
func (c *Config) RPID() string {
	if c.WebAuthn.RPID != "" {
		return c.WebAuthn.RPID
	}
	if u, err := url.Parse(c.Server.PublicURL); err == nil {
		return u.Hostname()
	}
	return ""
}

// Issuer is the token issuer: the public URL without a trailing slash.
func (c *Config) Issuer() string { return strings.TrimRight(c.Server.PublicURL, "/") }

// IsProduction reports whether the server runs in production mode.
func (c *Config) IsProduction() bool { return c.Env == EnvProduction }

type multiErr []error

func joinErrs(errs []error) error { return multiErr(errs) }

func (m multiErr) Error() string {
	parts := make([]string, len(m))
	for i, e := range m {
		parts[i] = e.Error()
	}
	return strings.Join(parts, "\n  - ")
}

func (m multiErr) Unwrap() []error { return m }
