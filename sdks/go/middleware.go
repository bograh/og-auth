package ogauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

type contextKey struct{}

// FromContext returns the verified claims stored by Middleware.
func FromContext(ctx context.Context) (*Claims, bool) {
	c, ok := ctx.Value(contextKey{}).(*Claims)
	return c, ok
}

// NewContext returns ctx carrying claims. Useful in tests of your handlers.
func NewContext(ctx context.Context, claims *Claims) context.Context {
	return context.WithValue(ctx, contextKey{}, claims)
}

func problem(w http.ResponseWriter, status int, code, detail, challenge string) {
	if challenge != "" {
		w.Header().Set("WWW-Authenticate", challenge)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type": "https://og-auth.dev/problems/" + code, "title": http.StatusText(status),
		"status": status, "code": code, "detail": detail,
	})
}

// Middleware returns net/http middleware that requires a valid access token
// in the Authorization header and stores its claims in the request context.
// It has the standard func(http.Handler) http.Handler shape, so it works
// directly with chi's r.Use and any compatible router.
func (v *Verifier) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
			if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
				problem(w, http.StatusUnauthorized, "unauthenticated", "Send an access token in the Authorization header.", `Bearer`)
				return
			}
			claims, err := v.Verify(r.Context(), strings.TrimSpace(token))
			switch {
			case errors.Is(err, ErrRevocationUnavailable):
				// Not the caller's fault and worth retrying: 503, not 401.
				w.Header().Set("Retry-After", "5")
				problem(w, http.StatusServiceUnavailable, "auth_unavailable", "Authentication is temporarily unavailable.", "")
				return
			case err != nil:
				problem(w, http.StatusUnauthorized, "invalid_token", "The access token is invalid, expired or revoked.", `Bearer error="invalid_token"`)
				return
			}
			next.ServeHTTP(w, r.WithContext(NewContext(r.Context(), claims)))
		})
	}
}

// require builds middleware that allows the request when allow returns true.
func require(allow func(*Claims) bool, code, detail string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := FromContext(r.Context())
			if !ok {
				// Mounted without Middleware in front: fail closed.
				problem(w, http.StatusUnauthorized, "unauthenticated", "Send an access token in the Authorization header.", `Bearer`)
				return
			}
			if !allow(claims) {
				problem(w, http.StatusForbidden, code, detail, "")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireRole allows only tokens that carry role. Use after Middleware.
func RequireRole(role string) func(http.Handler) http.Handler {
	return require(func(c *Claims) bool { return c.HasRole(role) }, "insufficient_role", "You don't have the role this action needs.")
}

// RequirePermission allows only tokens that carry permission. Use after Middleware.
func RequirePermission(permission string) func(http.Handler) http.Handler {
	return require(func(c *Claims) bool { return c.HasPermission(permission) }, "insufficient_permission", "You don't have permission to do this.")
}

// RequireMFA allows only sessions authenticated with a second factor. Use
// after Middleware.
func RequireMFA() func(http.Handler) http.Handler {
	return require((*Claims).HasMFA, "mfa_required", "Sign in with two-step verification to do this.")
}
