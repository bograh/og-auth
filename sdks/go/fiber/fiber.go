// Package fiberogauth adapts the Og-Auth Go SDK to Fiber v3.
//
//	app := fiber.New()
//	app.Use(fiberogauth.Middleware(verifier))
//	app.Get("/admin", fiberogauth.RequireRole("admin"), handler)
package fiberogauth

import (
	"github.com/gofiber/fiber/v3"

	ogauth "github.com/og-auth/og-auth-go"
)

const claimsKey = "ogauth.claims"

func reject(c fiber.Ctx, e *ogauth.AuthError) error {
	if e.Challenge != "" {
		c.Set("WWW-Authenticate", e.Challenge)
	}
	if e.RetryAfter != "" {
		c.Set("Retry-After", e.RetryAfter)
	}
	c.Set("Cache-Control", "no-store")
	return c.Status(e.Status).JSON(e.Problem(), "application/problem+json")
}

// Middleware requires a valid access token.
func Middleware(v *ogauth.Verifier) fiber.Handler {
	return func(c fiber.Ctx) error {
		claims, aerr := v.Authenticate(c.Context(), c.Get("Authorization"))
		if aerr != nil {
			return reject(c, aerr)
		}
		c.Locals(claimsKey, claims)
		return c.Next()
	}
}

// Claims returns the verified claims, or nil outside Middleware.
func Claims(c fiber.Ctx) *ogauth.Claims {
	claims, _ := c.Locals(claimsKey).(*ogauth.Claims)
	return claims
}

func require(check ogauth.Check) fiber.Handler {
	return func(c fiber.Ctx) error {
		claims := Claims(c)
		if claims == nil {
			return reject(c, &ogauth.AuthError{Status: 401, Code: "unauthenticated", Detail: "Send an access token in the Authorization header.", Challenge: "Bearer"})
		}
		if aerr := check(claims); aerr != nil {
			return reject(c, aerr)
		}
		return c.Next()
	}
}

// RequireRole, RequirePermission and RequireMFA mirror the net/http guards.
func RequireRole(role string) fiber.Handler { return require(ogauth.RoleCheck(role)) }
func RequirePermission(permission string) fiber.Handler {
	return require(ogauth.PermissionCheck(permission))
}
func RequireMFA() fiber.Handler { return require(ogauth.MFACheck()) }
