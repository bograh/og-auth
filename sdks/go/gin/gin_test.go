package ginogauth_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	ogauth "github.com/og-auth/og-auth-go"
	ginogauth "github.com/og-auth/og-auth-go/gin"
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

type ginHarness struct{ h http.Handler }

func (g ginHarness) serve(t *testing.T, path, auth string) (int, string) {
	return do(t, g.h, path, auth)
}

func TestGin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	srv := ogauthtest.NewServer(t)
	r := gin.New()
	r.Use(ginogauth.Middleware(srv.Verifier(t)))
	me := func(c *gin.Context) {
		// Both accessors work.
		fromCtx, _ := ogauth.FromContext(c.Request.Context())
		c.String(200, ginogauth.Claims(c).Subject+"|"+fromCtx.Subject)
	}
	r.GET("/me", me)
	r.GET("/admin", ginogauth.RequireRole("admin"), me)
	run(t, ginHarness{r}, srv)
}
