package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestVersionAndHelp(t *testing.T) {
	if code, out, _ := runCLI(t, "version"); code != 0 || strings.TrimSpace(out) != version {
		t.Errorf("version: code=%d out=%q", code, out)
	}
	if code, out, _ := runCLI(t, "help"); code != 0 || !strings.Contains(out, "migrate up") {
		t.Errorf("help: code=%d out=%q", code, out)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"bogus"}, {"migrate"}, {"migrate", "sideways"}, {"keys"}, {"admin"}, {"admin", "delete"}, {"serve", "-nope"}} {
		if code, _, _ := runCLI(t, args...); code != 2 {
			t.Errorf("%v: exit code = %d, want 2", args, code)
		}
	}
}

func TestInvalidConfigIsReportedWithoutSecrets(t *testing.T) {
	t.Setenv("OGAUTH_MASTER_KEY", "not-a-valid-key-but-secret")
	t.Setenv("OGAUTH_DATABASE_URL", "mysql://root:dbsecret@db/og")
	t.Setenv("OGAUTH_REDIS_URL", "")
	t.Setenv("OGAUTH_SERVER_PUBLIC_URL", "")
	t.Setenv("OGAUTH_CONFIG", "")

	for _, args := range [][]string{{"serve"}, {"migrate", "up"}, {"keys", "rotate"}} {
		code, _, stderr := runCLI(t, args...)
		if code != 1 {
			t.Errorf("%v: exit code = %d, want 1", args, code)
		}
		for _, want := range []string{"OGAUTH_MASTER_KEY", "OGAUTH_DATABASE_URL", "OGAUTH_REDIS_URL", "OGAUTH_SERVER_PUBLIC_URL"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("%v: error should name %s:\n%s", args, want, stderr)
			}
		}
		for _, secret := range []string{"dbsecret", "not-a-valid-key-but-secret"} {
			if strings.Contains(stderr, secret) {
				t.Errorf("%v: error leaks %q:\n%s", args, secret, stderr)
			}
		}
	}
}

func TestHealthcheck(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" {
			t.Errorf("probed %s, want /readyz", r.URL.Path)
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	if code, _, stderr := runCLI(t, "healthcheck", "-addr", addr); code != 0 {
		t.Errorf("ready server: exit code = %d (%s)", code, stderr)
	}
	// The listen address also comes from the environment, as in the container.
	t.Setenv("OGAUTH_SERVER_ADDR", addr)
	if code, _, _ := runCLI(t, "healthcheck"); code != 0 {
		t.Errorf("env address: exit code = %d", code)
	}

	status = http.StatusServiceUnavailable
	if code, _, _ := runCLI(t, "healthcheck"); code != 1 {
		t.Errorf("unready server: exit code = %d, want 1", code)
	}
	srv.Close()
	if code, _, _ := runCLI(t, "healthcheck"); code != 1 {
		t.Errorf("stopped server: exit code = %d, want 1", code)
	}
	if code, _, _ := runCLI(t, "healthcheck", "-addr", "nonsense"); code != 1 {
		t.Errorf("bad address: exit code = %d, want 1", code)
	}
}
