// Package e2e exercises the whole server over HTTP against real PostgreSQL
// and Redis: the same wiring `og-auth serve` uses.
package e2e

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"

	"github.com/og-auth/og-auth/server/internal/app"
	"github.com/og-auth/og-auth/server/internal/config"
	"github.com/og-auth/og-auth/server/internal/logging"
	"github.com/og-auth/og-auth/server/internal/mail"
	"github.com/og-auth/og-auth/server/internal/service"
	"github.com/og-auth/og-auth/server/internal/testutil"
)

const (
	masterKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	goodPass  = "correct-horse-battery-staple"
)

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// mailbox captures outgoing email.
type mailbox struct {
	mu   sync.Mutex
	msgs []mail.Message
}

func (m *mailbox) Send(_ context.Context, msg mail.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.msgs = append(m.msgs, msg)
	return nil
}

func (m *mailbox) find(to, subjectPart string, skip int) (mail.Message, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, msg := range m.msgs {
		if strings.EqualFold(msg.To, to) && strings.Contains(msg.Subject, subjectPart) {
			if skip == 0 {
				return msg, true
			}
			skip--
		}
	}
	return mail.Message{}, false
}

func (m *mailbox) count(to string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, msg := range m.msgs {
		if strings.EqualFold(msg.To, to) {
			n++
		}
	}
	return n
}

// breachList treats listed passwords as breached.
type breachList map[string]bool

func (b breachList) Breached(_ context.Context, pw string) (bool, error) { return b[pw], nil }

type env struct {
	t      *testing.T
	idp    *fakeIDP
	app    *app.App
	svc    *service.Service
	srv    *httptest.Server
	mail   *mailbox
	sms    *smsbox
	logs   *syncBuffer
	cfg    *config.Config
	offset atomic.Int64 // clock skew applied to the server, in nanoseconds
	// inProject, when set, is the project newApp, apiKey and friends act in.
	inProject uuid.UUID
}

func (e *env) now() time.Time          { return time.Now().Add(time.Duration(e.offset.Load())) }
func (e *env) advance(d time.Duration) { e.offset.Add(int64(d)) }

var ipCounter atomic.Uint32

func newEnv(t *testing.T, mutate ...func(*config.Config)) *env {
	t.Helper()
	pgURL, redisURL := testutil.Shared(t)
	cfg := config.Default()
	cfg.Env = config.EnvDevelopment
	cfg.MasterKey = config.Secret(masterKey)
	cfg.Server.PublicURL = "http://auth.test"
	cfg.Database.URL = config.Secret(pgURL)
	cfg.Redis.URL = config.Secret(redisURL)
	cfg.Security.Argon2 = config.Argon2{MemoryKiB: 64, Iterations: 1, Parallelism: 1}
	// Tests give each client its own address through X-Forwarded-For.
	cfg.Security.TrustedProxies = "127.0.0.0/8"
	// Webhook receivers in these tests listen on loopback.
	cfg.Security.WebhookAllowPrivate = true
	for _, m := range mutate {
		m(&cfg)
	}
	if cfg.IsProduction() {
		cfg.Security.WebhookAllowPrivate = false // refused in production
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	e := &env{t: t, mail: &mailbox{}, sms: &smsbox{}, logs: &syncBuffer{}, cfg: &cfg}
	e.idp = newFakeIDP(t, e.now)
	logger := logging.New(e.logs, "debug", "json")
	work := true
	a, err := app.New(context.Background(), &cfg, logger, app.Options{
		Sender: e.mail, SMS: e.sms, Breach: breachList{"password123456": true}, Now: e.now, Work: &work,
		OAuth: map[string]service.OAuthEndpoints{
			"google": {Issuer: e.idp.srv.URL},
			"github": {AuthURL: e.idp.srv.URL + "/login/oauth/authorize", TokenURL: e.idp.srv.URL + "/login/oauth/access_token", APIURL: e.idp.srv.URL + "/api"},
		},
	})
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := a.StartBackground(ctx); err != nil {
		t.Fatal(err)
	}
	e.app, e.svc = a, a.Service()
	e.srv = httptest.NewServer(a.Handler())
	t.Cleanup(func() {
		e.srv.CloseClientConnections()
		stopCtx, stop := context.WithTimeout(context.Background(), 10*time.Second)
		a.StopBackground(stopCtx)
		stop()
		e.srv.Close()
		cancel()
		a.Close()
	})
	return e
}

// ctx is a context scoped to the project the env's helpers act in (the
// default project unless a test switched it).
func (e *env) ctx() context.Context {
	return service.WithProject(context.Background(), e.project())
}

// project returns the project the env's helpers act in.
func (e *env) project() uuid.UUID {
	if e.inProject != uuid.Nil {
		return e.inProject
	}
	return service.DefaultProjectID
}

// newApp registers an app of the given type and returns its ID.
func (e *env) newApp(appType string, origins ...string) uuid.UUID {
	e.t.Helper()
	name, appURL := "Acme "+appType, "https://app.example.com/welcome"
	urlPtr := &appURL
	a, err := e.svc.AdminCreateApp(e.ctx(), service.RequestMeta{}, service.Actor{Type: "system"}, service.AppInput{
		Name: &name, Type: &appType, AllowedOrigins: origins, AppURL: &urlPtr,
		RedirectURIs: []string{"https://app.example.com/callback"},
	})
	if err != nil {
		e.t.Fatalf("create app: %v", err)
	}
	return a.ID
}

var tokenInLink = regexp.MustCompile(`og_token=([A-Za-z0-9_-]+)`)

// waitMail waits for the nth (0-based) email to `to` whose subject contains
// subjectPart.
func (e *env) waitMail(to, subjectPart string, nth int) mail.Message {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if msg, ok := e.mail.find(to, subjectPart, nth); ok {
			return msg
		}
		time.Sleep(20 * time.Millisecond)
	}
	e.t.Fatalf("no email to %s with subject containing %q (#%d)", to, subjectPart, nth)
	return mail.Message{}
}

// mailToken extracts the single-use token from an emailed link.
func (e *env) mailToken(to, subjectPart string, nth int) string {
	e.t.Helper()
	msg := e.waitMail(to, subjectPart, nth)
	m := tokenInLink.FindStringSubmatch(msg.Text)
	if m == nil {
		e.t.Fatalf("no og_token in email:\n%s", msg.Text)
	}
	return m[1]
}

// settle waits for request-spawned background work and queued email.
func (e *env) settle() {
	e.svc.Wait()
	time.Sleep(300 * time.Millisecond)
}

func uniqueEmail(prefix string) string {
	return fmt.Sprintf("%s-%s@example.com", prefix, strings.ReplaceAll(uuid.NewString()[:13], "-", ""))
}

// client is one device: its own IP, cookie jar and tokens.
type client struct {
	t       *testing.T
	e       *env
	http    *http.Client
	ip      string
	ua      string
	origin  string
	csrf    string
	access  string
	refresh string
}

func (e *env) client() *client {
	jar, _ := cookiejar.New(nil)
	n := ipCounter.Add(1)
	return &client{
		t: e.t, e: e, ip: fmt.Sprintf("198.51.%d.%d", n/250%250, n%250+1),
		ua:   "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
		http: &http.Client{Jar: jar, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

type response struct {
	status int
	header http.Header
	body   []byte
}

func (r response) json(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.body, &m); err != nil {
		t.Fatalf("response is not a JSON object (status %d): %s", r.status, r.body)
	}
	return m
}

func (r response) code(t *testing.T) string {
	t.Helper()
	code, _ := r.json(t)["code"].(string)
	return code
}

type reqOpt func(*http.Request)

func withBearer(token string) reqOpt {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
}

func withHeader(k, v string) reqOpt { return func(r *http.Request) { r.Header.Set(k, v) } }

func noAuth() reqOpt { return func(r *http.Request) { r.Header.Del("Authorization") } }

func (c *client) do(method, path string, body any, opts ...reqOpt) response {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			c.t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, c.e.srv.URL+path, rd)
	if err != nil {
		c.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Forwarded-For", c.ip)
	req.Header.Set("User-Agent", c.ua)
	if c.origin != "" {
		req.Header.Set("Origin", c.origin)
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	if c.access != "" {
		req.Header.Set("Authorization", "Bearer "+c.access)
	}
	for _, o := range opts {
		o(req)
	}
	res, err := c.http.Do(req)
	if err != nil {
		c.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return response{status: res.StatusCode, header: res.Header, body: raw}
}

func (c *client) expect(want int, method, path string, body any, opts ...reqOpt) response {
	c.t.Helper()
	res := c.do(method, path, body, opts...)
	if res.status != want {
		c.t.Fatalf("%s %s: status %d, want %d\n%s", method, path, res.status, want, res.body)
	}
	return res
}

// cookies returns the cookies the client holds for the server.
func (c *client) cookies() map[string]*http.Cookie {
	u, _ := url.Parse(c.e.srv.URL)
	out := map[string]*http.Cookie{}
	for _, ck := range c.http.Jar.Cookies(u) {
		out[ck.Name] = ck
	}
	return out
}

// register signs up and verifies a new account, returning its email.
func (c *client) register(appID uuid.UUID) string {
	c.t.Helper()
	email := uniqueEmail("user")
	c.expect(202, "POST", "/v1/signup", map[string]any{"app_id": appID, "email": email, "password": goodPass, "display_name": "Dana"})
	token := c.e.mailToken(email, "Confirm your email", 0)
	c.expect(204, "POST", "/v1/email/verify", map[string]any{"token": token})
	return email
}

// signIn signs in with a password and stores the returned tokens.
func (c *client) signIn(appID uuid.UUID, email, pw string) response {
	c.t.Helper()
	res := c.expect(200, "POST", "/v1/signin/password", map[string]any{"app_id": appID, "email": email, "password": pw}, noAuth())
	c.adopt(res)
	return res
}

// adopt stores tokens from an authentication response.
func (c *client) adopt(res response) {
	c.t.Helper()
	m := res.json(c.t)
	if at, ok := m["access_token"].(string); ok {
		c.access = at
	}
	if rt, ok := m["refresh_token"].(string); ok {
		c.refresh = rt
	}
}

// totpCode returns the current code for a base32 secret, on the server's clock.
func (e *env) totpCode(secret string, at time.Time) string {
	e.t.Helper()
	code, err := totp.GenerateCodeCustom(secret, at, totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if err != nil {
		e.t.Fatal(err)
	}
	return code
}

func redisClient(t *testing.T, e *env) *redis.Client {
	t.Helper()
	opts, err := redis.ParseURL(e.cfg.Redis.URL.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	rdb := redis.NewClient(opts)
	t.Cleanup(func() { _ = rdb.Close() })
	return rdb
}

// claims decodes the payload of the client's access token (unverified: the
// server already verified it; tests only inspect it).
func (c *client) claims() map[string]any {
	c.t.Helper()
	parts := strings.Split(c.access, ".")
	if len(parts) != 3 {
		c.t.Fatalf("not a JWT: %q", c.access)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		c.t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		c.t.Fatal(err)
	}
	return m
}

// operator creates an owner operator who has signed in with MFA and
// returns their client.
func (e *env) operator() *client {
	e.t.Helper()
	email := uniqueEmail("op")
	if _, err := e.svc.CreateAdmin(context.Background(), email, goodPass); err != nil {
		e.t.Fatal(err)
	}
	c := e.client()
	c.signIn(service.DashboardAppID, email, goodPass)
	c.enrollTOTP()
	return c
}

// smsbox records text messages instead of sending them.
type smsbox struct {
	mu   sync.Mutex
	sent []struct{ to, body string }
}

func (b *smsbox) Send(_ context.Context, to, body string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sent = append(b.sent, struct{ to, body string }{to, body})
	return nil
}

// lastCode waits for a text to `to` and returns its six-digit code.
func (e *env) lastCode(to string) string {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		e.sms.mu.Lock()
		for i := len(e.sms.sent) - 1; i >= 0; i-- {
			if m := e.sms.sent[i]; m.to == to {
				e.sms.mu.Unlock()
				return m.body[:6]
			}
		}
		e.sms.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	e.t.Fatalf("no text to %s", to)
	return ""
}

func (e *env) textsTo(to string) int {
	e.sms.mu.Lock()
	defer e.sms.mu.Unlock()
	n := 0
	for _, m := range e.sms.sent {
		if m.to == to {
			n++
		}
	}
	return n
}
