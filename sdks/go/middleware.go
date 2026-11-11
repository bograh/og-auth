package ogauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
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

// AuthError says how to answer a request that failed authentication.
type AuthError struct {
	Status     int
	Code       string
	Detail     string
	Challenge  string // WWW-Authenticate value, if any
	RetryAfter string // Retry-After value, if any
}

// Authenticate checks an Authorization header value ("Bearer <token>").
// Framework adapters use it; with net/http, use Middleware.
func (v *Verifier) Authenticate(ctx context.Context, authorization string) (*Claims, *AuthError) {
	scheme, token, ok := strings.Cut(authorization, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
		return nil, &AuthError{Status: http.StatusUnauthorized, Code: "unauthenticated", Detail: "Send an access token in the Authorization header.", Challenge: "Bearer"}
	}
	claims, err := v.Verify(ctx, strings.TrimSpace(token))
	switch {
	case errors.Is(err, ErrRevocationUnavailable):
		// Not the caller's fault and worth retrying: 503, not 401.
		return nil, &AuthError{Status: http.StatusServiceUnavailable, Code: "auth_unavailable", Detail: "Authentication is temporarily unavailable.", RetryAfter: "5"}
	case err != nil:
		return nil, &AuthError{Status: http.StatusUnauthorized, Code: "invalid_token", Detail: "The access token is invalid, expired or revoked.", Challenge: `Bearer error="invalid_token"`}
	}
	return claims, nil
}

// Problem renders the error as an RFC 9457 problem body.
func (e *AuthError) Problem() map[string]any {
	return map[string]any{"type": "https://og-auth.dev/problems/" + e.Code, "title": http.StatusText(e.Status), "status": e.Status, "code": e.Code, "detail": e.Detail}
}

// Middleware returns net/http middleware that requires a valid access token
// in the Authorization header and stores its claims in the request context.
// It has the standard func(http.Handler) http.Handler shape, so it works
// directly with chi's r.Use and any compatible router.
func (v *Verifier) Middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, aerr := v.Authenticate(r.Context(), r.Header.Get("Authorization"))
			if aerr != nil {
				if aerr.RetryAfter != "" {
					w.Header().Set("Retry-After", aerr.RetryAfter)
				}
				problem(w, aerr.Status, aerr.Code, aerr.Detail, aerr.Challenge)
				return
			}
			next.ServeHTTP(w, r.WithContext(NewContext(r.Context(), claims)))
		})
	}
}

// Check reports whether claims pass a guard, and the refusal if not. It
// lets framework adapters reuse RequireRole and friends.
type Check func(*Claims) *AuthError

// RoleCheck, PermissionCheck and MFACheck are the guards behind
// RequireRole, RequirePermission and RequireMFA.
func RoleCheck(role string) Check {
	return func(c *Claims) *AuthError {
		if c.HasRole(role) {
			return nil
		}
		return &AuthError{Status: http.StatusForbidden, Code: "insufficient_role", Detail: "You don't have the role this action needs."}
	}
}

func PermissionCheck(permission string) Check {
	return func(c *Claims) *AuthError {
		if c.HasPermission(permission) {
			return nil
		}
		return &AuthError{Status: http.StatusForbidden, Code: "insufficient_permission", Detail: "You don't have permission to do this."}
	}
}

// ScopeCheck allows tokens granted scope, typically machine tokens.
func ScopeCheck(scope string) Check {
	return func(c *Claims) *AuthError {
		if c.HasScope(scope) {
			return nil
		}
		return &AuthError{Status: http.StatusForbidden, Code: "insufficient_scope", Detail: "The token was not granted the scope this action needs."}
	}
}

func MFACheck() Check {
	return func(c *Claims) *AuthError {
		if c.HasMFA() {
			return nil
		}
		return &AuthError{Status: http.StatusForbidden, Code: "mfa_required", Detail: "Sign in with two-step verification to do this."}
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

// RequireScope allows only tokens granted scope. Use after Middleware.
func RequireScope(scope string) func(http.Handler) http.Handler {
	return require(func(c *Claims) bool { return c.HasScope(scope) }, "insufficient_scope", "The token was not granted the scope this action needs.")
}

// RequireMFA allows only sessions authenticated with a second factor. Use
// after Middleware.
func RequireMFA() func(http.Handler) http.Handler {
	return require((*Claims).HasMFA, "mfa_required", "Sign in with two-step verification to do this.")
}

// RequireRecentAuth allows only sessions whose user authenticated within
// maxAge, for step-up on sensitive actions (AUTH-12). When it refuses, have
// the client call POST /v1/me/reauthenticate and retry.
func RequireRecentAuth(maxAge time.Duration) func(http.Handler) http.Handler {
	return require(func(c *Claims) bool { return time.Since(c.AuthTime) <= maxAge },
		"reauthentication_required", "Confirm it's you to continue.")
}

// RequireOrg allows only tokens acting for an organization.
func RequireOrg() func(http.Handler) http.Handler {
	return require(func(c *Claims) bool { return c.OrgID != "" }, "organization_required", "Choose an organization first.")
}

// RejectImpersonation refuses requests from a support session in which an
// operator is acting as the user.
func RejectImpersonation() func(http.Handler) http.Handler {
	return require(func(c *Claims) bool { return !c.Impersonated() }, "impersonation_restricted", "This can't be done while impersonating a user.")
}
