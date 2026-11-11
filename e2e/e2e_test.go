package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	tcredis "github.com/testcontainers/testcontainers-go/modules/redis"
	"github.com/testcontainers/testcontainers-go/wait"

	ogauth "github.com/og-auth/og-auth-go"
)

const (
	dashboardAppID = "00000000-0000-7000-8000-00000000da5b"
	adminEmail     = "root@example.com"
	adminPassword  = "operator-passphrase-1"
	userPassword   = "correct-horse-battery-staple"
)

type api struct {
	t    *testing.T
	base string
	http *http.Client
}

func (a *api) call(method, path, bearer string, body, out any) int {
	a.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, a.base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := a.http.Do(req)
	if err != nil {
		a.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			a.t.Fatalf("%s %s: decode %q: %v", method, path, raw, err)
		}
	}
	return res.StatusCode
}

func (a *api) must(want int, method, path, bearer string, body, out any) {
	a.t.Helper()
	if got := a.call(method, path, bearer, body, out); got != want {
		a.t.Fatalf("%s %s: status %d, want %d", method, path, got, want)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

var tokenInLink = regexp.MustCompile(`og_token=([A-Za-z0-9_-]+)`)

// mailToken reads the newest email to `to` from Mailpit and returns the
// single-use token in its link: proof the SMTP path really delivers.
func mailToken(t *testing.T, mailpitURL, to string) string {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		var list struct {
			Messages []struct {
				ID string
				To []struct{ Address string }
			}
		}
		res, err := http.Get(mailpitURL + "/api/v1/messages")
		if err == nil {
			_ = json.NewDecoder(res.Body).Decode(&list)
			res.Body.Close()
		}
		for _, m := range list.Messages {
			if len(m.To) > 0 && strings.EqualFold(m.To[0].Address, to) {
				var msg struct{ Text, HTML string }
				res, err := http.Get(mailpitURL + "/api/v1/message/" + m.ID)
				if err != nil {
					continue
				}
				_ = json.NewDecoder(res.Body).Decode(&msg)
				res.Body.Close()
				if match := tokenInLink.FindStringSubmatch(msg.Text); match != nil && strings.Contains(msg.HTML, "<a ") {
					return match[1]
				}
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("no email with a link arrived for %s", to)
	return ""
}

func TestProductEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker (skipped with -short)")
	}
	ctx := context.Background()

	// --- infrastructure ---------------------------------------------------
	pg, err := tcpostgres.Run(ctx, "postgres:17-alpine", tcpostgres.WithDatabase("ogauth"),
		tcpostgres.WithUsername("ogauth"), tcpostgres.WithPassword("ogauth"), tcpostgres.BasicWaitStrategies())
	testcontainers.CleanupContainer(t, pg)
	if err != nil {
		t.Fatal(err)
	}
	pgURL, _ := pg.ConnectionString(ctx, "sslmode=disable")
	rd, err := tcredis.Run(ctx, "redis:7-alpine")
	testcontainers.CleanupContainer(t, rd)
	if err != nil {
		t.Fatal(err)
	}
	redisURL, _ := rd.ConnectionString(ctx)
	mailpit, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image: "axllent/mailpit:latest", ExposedPorts: []string{"1025/tcp", "8025/tcp"},
			WaitingFor: wait.ForHTTP("/api/v1/info").WithPort("8025/tcp"),
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, mailpit)
	if err != nil {
		t.Fatal(err)
	}
	mailHost, _ := mailpit.Host(ctx)
	smtpPort, _ := mailpit.MappedPort(ctx, "1025/tcp")
	mailAPIPort, _ := mailpit.MappedPort(ctx, "8025/tcp")
	mailpitURL := fmt.Sprintf("http://%s:%s", mailHost, mailAPIPort.Port())

	// --- the real binary ---------------------------------------------------
	bin := filepath.Join(t.TempDir(), "og-auth")
	build := exec.Command("go", "build", "-o", bin, "./cmd/og-auth")
	build.Dir = "../server"
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	port := freePort(t)
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	env := append(os.Environ(),
		"OGAUTH_ENV=development",
		"OGAUTH_MASTER_KEY=MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
		"OGAUTH_SERVER_ADDR="+fmt.Sprintf("127.0.0.1:%d", port),
		"OGAUTH_SERVER_PUBLIC_URL="+base,
		"OGAUTH_DATABASE_URL="+pgURL,
		"OGAUTH_REDIS_URL="+redisURL,
		"OGAUTH_SECURITY_BREACH_CHECK=off",
		"OGAUTH_SERVER_METRICS_ADDR=127.0.0.1:0",
		"OGAUTH_SECURITY_ARGON2_MEMORY_KIB=1024",
		"OGAUTH_SECURITY_ARGON2_ITERATIONS=1",
		"OGAUTH_SECURITY_ARGON2_PARALLELISM=1",
		"OGAUTH_EMAIL_FROM=Og-Auth <no-reply@og-auth.test>",
		"OGAUTH_EMAIL_SMTP_HOST="+mailHost,
		"OGAUTH_EMAIL_SMTP_PORT="+smtpPort.Port(),
		"OGAUTH_EMAIL_SMTP_TLS=none",
		"OGAUTH_ADMIN_PASSWORD="+adminPassword,
	)
	var logs bytes.Buffer
	server := exec.Command(bin, "serve")
	server.Env, server.Stdout, server.Stderr = env, &logs, &logs
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- server.Wait() }()
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			_ = server.Process.Kill()
		}
		if t.Failed() {
			t.Logf("server logs:\n%s", logs.String())
		}
	})

	jar, _ := cookiejar.New(nil)
	a := &api{t: t, base: base, http: &http.Client{Jar: jar, Timeout: 15 * time.Second}}
	ready := false
	for i := 0; i < 150 && !ready; i++ {
		res, err := http.Get(base + "/readyz")
		if err == nil {
			ready = res.StatusCode == 200
			res.Body.Close()
		}
		if !ready {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if !ready {
		t.Fatal("server did not become ready")
	}

	// --- first operator: CLI, then dashboard sign-in and MFA ---------------
	create := exec.Command(bin, "admin", "create", "-email", adminEmail)
	create.Env = env
	if out, err := create.CombinedOutput(); err != nil || !strings.Contains(string(out), "operator "+adminEmail+" created") {
		t.Fatalf("admin create: %v\n%s", err, out)
	}
	var tokens struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		SessionID    string `json:"session_id"`
	}
	a.must(200, "POST", "/v1/signin/password", "", map[string]any{"app_id": dashboardAppID, "email": adminEmail, "password": adminPassword}, &tokens)
	operator := tokens.AccessToken
	if got := a.call("GET", "/v1/admin/users", operator, nil, nil); got != 403 {
		t.Fatalf("operator without MFA reached the admin API: %d", got)
	}
	var enroll struct {
		FactorID string `json:"factor_id"`
		Secret   string `json:"secret"`
	}
	a.must(201, "POST", "/v1/me/mfa/totp", operator, map[string]any{"name": "e2e"}, &enroll)
	code, _ := totp.GenerateCode(enroll.Secret, time.Now())
	a.must(200, "POST", "/v1/me/mfa/totp/"+enroll.FactorID+"/confirm", operator, map[string]any{"code": code}, nil)

	var key struct {
		Key string `json:"key"`
	}
	a.must(201, "POST", "/v1/admin/api-keys", operator, map[string]any{
		"name": "backend", "scopes": []string{"users:read", "users:write", "sessions:read", "sessions:write", "apps:write", "api_keys:read", "api_keys:write", "revocations:read"},
	}, &key)
	var app struct {
		ID string `json:"id"`
	}
	a.must(201, "POST", "/v1/admin/apps", key.Key, map[string]any{"name": "Example API", "type": "native", "app_url": "http://localhost:5173/"}, &app)

	// --- an end user signs up through real SMTP ----------------------------
	const email = "dana@example.com"
	a.must(202, "POST", "/v1/signup", "", map[string]any{"app_id": app.ID, "email": email, "password": userPassword}, nil)
	a.must(204, "POST", "/v1/email/verify", "", map[string]any{"token": mailToken(t, mailpitURL, email)}, nil)
	signIn := func() string {
		a.must(200, "POST", "/v1/signin/password", "", map[string]any{"app_id": app.ID, "email": email, "password": userPassword}, &tokens)
		return tokens.AccessToken
	}
	userToken := signIn()
	sessionID := tokens.SessionID

	// --- a resource server using the Go SDK --------------------------------
	standard, err := ogauth.NewVerifier(ctx, ogauth.Config{Issuer: base, Audience: app.ID})
	if err != nil {
		t.Fatal(err)
	}
	defer standard.Close()
	strict, err := ogauth.NewVerifier(ctx, ogauth.Config{Issuer: base, Audience: app.ID, Strict: true, APIKey: key.Key})
	if err != nil {
		t.Fatal(err)
	}
	defer strict.Close()

	claims, err := strict.Verify(ctx, userToken)
	if err != nil {
		t.Fatalf("SDK rejected a genuine token: %v", err)
	}
	if claims.SessionID != sessionID || claims.Audience != app.ID || len(claims.AMR) != 1 || claims.AMR[0] != "pwd" || claims.HasMFA() {
		t.Fatalf("claims: %+v", claims)
	}
	// A token for another app of the same issuer is refused.
	if _, err := strict.Verify(ctx, operator); !errors.Is(err, ogauth.ErrInvalidToken) {
		t.Fatalf("token for the dashboard app accepted by the example API: %v", err)
	}

	admin, err := ogauth.NewAdminClient(base, key.Key)
	if err != nil {
		t.Fatal(err)
	}
	page, err := admin.Users.List(ctx, ogauth.ListUsersParams{Query: "dana@"})
	if err != nil || len(page.Data) != 1 || page.Data[0].ID != claims.Subject || !page.Data[0].EmailVerified {
		t.Fatalf("admin client list: %+v %v", page, err)
	}
	sessions, err := admin.Sessions.ListForUser(ctx, claims.Subject, false)
	if err != nil || len(sessions) != 1 || sessions[0].ID != sessionID {
		t.Fatalf("admin client sessions: %+v %v", sessions, err)
	}

	// --- REV-5: revocation reaches the resource server in < 5 s ------------
	time.Sleep(300 * time.Millisecond) // let the SDK's stream connect
	start := time.Now()
	if err := admin.Sessions.Revoke(ctx, sessionID); err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := strict.Verify(ctx, userToken); errors.Is(err, ogauth.ErrRevoked) {
			break
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("PRD exit criterion failed: revocation did not propagate to the strict-mode SDK within 5 s")
		}
		time.Sleep(2 * time.Millisecond)
	}
	propagation := time.Since(start)
	t.Logf("single-session revocation propagated to the SDK in %v", propagation)
	if propagation > time.Second {
		t.Errorf("propagation took %v; the p50 target is < 1 s", propagation)
	}
	// Standard mode trades this for zero coordination: the token stays
	// valid there until it expires. Documented behaviour, asserted so a
	// change is deliberate.
	if _, err := standard.Verify(ctx, userToken); err != nil {
		t.Fatalf("standard-mode verifier: %v", err)
	}

	// "Revoke everything" for a user, then a fresh sign-in keeps working.
	second := signIn()
	if _, err := strict.Verify(ctx, second); err != nil {
		t.Fatalf("new session after single revocation: %v", err)
	}
	start = time.Now()
	if err := admin.Sessions.RevokeAllForUser(ctx, claims.Subject); err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := strict.Verify(ctx, second); errors.Is(err, ogauth.ErrRevoked) {
			break
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("user-level revocation did not propagate within 5 s")
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Logf("user-level revocation propagated to the SDK in %v", time.Since(start))
	third := signIn()
	if _, err := strict.Verify(ctx, third); err != nil {
		t.Fatalf("token issued right after revoke-all was rejected: %v", err)
	}

	// Disabling the user through the SDK locks them out everywhere.
	if _, err := admin.Users.Disable(ctx, claims.Subject); err != nil {
		t.Fatal(err)
	}
	if got := a.call("GET", "/v1/me", third, nil, nil); got != 401 {
		t.Fatalf("disabled user still authenticated on the server: %d", got)
	}

	// --- the Python SDK against the same server (GAP-029) -------------------
	pythonSDK(t, base, app.ID, key.Key)

	// --- graceful shutdown with a live SSE stream --------------------------
	if err := server.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		stopped = true
		if err != nil {
			t.Fatalf("server exited uncleanly: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("server did not shut down within 15 s of SIGTERM")
	}
	for _, secret := range []string{adminPassword, userPassword, key.Key, userToken, enroll.Secret, "ogauth:ogauth@"} {
		if strings.Contains(logs.String(), secret) {
			t.Errorf("server logs contain a secret (%.12s…)", secret)
		}
	}
}

// pythonSDK runs sdks/python/tests_live against the running server: the
// sync and async verifiers in strict mode, revocation through the stream,
// and the admin client. It needs uv; CI has it, and so must any machine
// with CI set.
func pythonSDK(t *testing.T, base, appID, apiKey string) {
	t.Helper()
	uv, err := exec.LookPath("uv")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("uv is required in CI for the Python SDK's live test")
		}
		t.Log("uv not found: skipping the Python SDK's live test")
		return
	}
	dir, err := filepath.Abs("../sdks/python")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(uv, "run", "--locked", "pytest", "-q", "-s", "tests_live")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "OGAUTH_LIVE_ISSUER="+base, "OGAUTH_LIVE_APP_ID="+appID, "OGAUTH_LIVE_API_KEY="+apiKey)
	out, err := cmd.CombinedOutput()
	t.Logf("python SDK live test:\n%s", out)
	if err != nil {
		t.Fatalf("python SDK live test failed: %v", err)
	}
}
