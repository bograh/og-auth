package fiberogauth_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"

	fiberogauth "github.com/og-auth/og-auth-go/fiber"
	"github.com/og-auth/og-auth-go/ogauthtest"
)

type harness interface {
	// serve runs a request through a router with GET /me (signed in) and
	// GET /admin (role "admin") and returns status and body.
	serve(t *testing.T, path, authorization string) (int, string)
}

func run(t *testing.T, h harness, srv *ogauthtest.Server) {
	t.Helper()
	admin := "Bearer " + srv.Token(ogauthtest.Claims{Subject: "u_admin", Roles: []string{"admin"}})
	plain := "Bearer " + srv.Token(ogauthtest.Claims{Subject: "u_plain"})
	cases := []struct {
		path, auth string
		status     int
		contains   string
	}{
		{"/me", "", 401, "unauthenticated"},
		{"/me", "Bearer nope", 401, "invalid_token"},
		{"/me", plain, 200, "u_plain"},
		{"/admin", plain, 403, "insufficient_role"},
		{"/admin", admin, 200, "u_admin"},
	}
	for _, tc := range cases {
		status, body := h.serve(t, tc.path, tc.auth)
		if status != tc.status || !strings.Contains(body, tc.contains) {
			t.Errorf("%s with %q: %d %s", tc.path, tc.auth[:min(len(tc.auth), 12)], status, body)
		}
	}
}

func do(t *testing.T, h http.Handler, path, authorization string) (int, string) {
	t.Helper()
	r := httptest.NewRequest("GET", path, nil)
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	b, _ := io.ReadAll(w.Result().Body)
	return w.Code, string(b)
}

type fiberHarness struct{ app *fiber.App }

func (f fiberHarness) serve(t *testing.T, path, auth string) (int, string) {
	t.Helper()
	r := httptest.NewRequest("GET", path, nil)
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	res, err := f.app.Test(r)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestFiber(t *testing.T) {
	srv := ogauthtest.NewServer(t)
	app := fiber.New()
	app.Use(fiberogauth.Middleware(srv.Verifier(t)))
	me := func(c fiber.Ctx) error { return c.SendString(fiberogauth.Claims(c).Subject) }
	app.Get("/me", me)
	app.Get("/admin", fiberogauth.RequireRole("admin"), me)
	run(t, fiberHarness{app}, srv)
}

var _ = do
