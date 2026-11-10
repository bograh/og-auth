// Package echoogauth adapts the Og-Auth Go SDK to Echo.
//
//	e := echo.New()
//	e.Use(echoogauth.Middleware(verifier))
//	e.GET("/admin", handler, echoogauth.RequireRole("admin"))
package echoogauth

import (
	"github.com/labstack/echo/v5"

	ogauth "github.com/og-auth/og-auth-go"
)

const claimsKey = "ogauth.claims"

func reject(c *echo.Context, e *ogauth.AuthError) error {
	h := c.Response().Header()
	if e.Challenge != "" {
		h.Set("WWW-Authenticate", e.Challenge)
	}
	if e.RetryAfter != "" {
		h.Set("Retry-After", e.RetryAfter)
	}
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "application/problem+json")
	return c.JSON(e.Status, e.Problem())
}

// Middleware requires a valid access token.
func Middleware(v *ogauth.Verifier) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			claims, aerr := v.Authenticate(c.Request().Context(), c.Request().Header.Get("Authorization"))
			if aerr != nil {
				return reject(c, aerr)
			}
			c.Set(claimsKey, claims)
			c.SetRequest(c.Request().WithContext(ogauth.NewContext(c.Request().Context(), claims)))
			return next(c)
		}
	}
}

// Claims returns the verified claims, or nil outside Middleware.
func Claims(c *echo.Context) *ogauth.Claims {
	claims, _ := c.Get(claimsKey).(*ogauth.Claims)
	return claims
}

func require(check ogauth.Check) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			claims := Claims(c)
			if claims == nil {
				return reject(c, &ogauth.AuthError{Status: 401, Code: "unauthenticated", Detail: "Send an access token in the Authorization header.", Challenge: "Bearer"})
			}
			if aerr := check(claims); aerr != nil {
				return reject(c, aerr)
			}
			return next(c)
		}
	}
}

// RequireRole, RequirePermission and RequireMFA mirror the net/http guards.
func RequireRole(role string) echo.MiddlewareFunc { return require(ogauth.RoleCheck(role)) }
func RequirePermission(permission string) echo.MiddlewareFunc {
	return require(ogauth.PermissionCheck(permission))
}
func RequireMFA() echo.MiddlewareFunc { return require(ogauth.MFACheck()) }
