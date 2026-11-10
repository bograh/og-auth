// Package ginogauth adapts the Og-Auth Go SDK to Gin.
//
//	r := gin.New()
//	r.Use(ginogauth.Middleware(verifier))
//	r.GET("/admin", ginogauth.RequireRole("admin"), handler)
//	// in a handler: claims := ginogauth.Claims(c)
package ginogauth

import (
	"github.com/gin-gonic/gin"

	ogauth "github.com/og-auth/og-auth-go"
)

const claimsKey = "ogauth.claims"

func abort(c *gin.Context, e *ogauth.AuthError) {
	if e.Challenge != "" {
		c.Header("WWW-Authenticate", e.Challenge)
	}
	if e.RetryAfter != "" {
		c.Header("Retry-After", e.RetryAfter)
	}
	c.Header("Cache-Control", "no-store")
	c.Header("Content-Type", "application/problem+json")
	c.AbortWithStatusJSON(e.Status, e.Problem())
}

// Middleware requires a valid access token. The claims are available from
// Claims(c) and from ogauth.FromContext(c.Request.Context()).
func Middleware(v *ogauth.Verifier) gin.HandlerFunc {
	return func(c *gin.Context) {
		claims, aerr := v.Authenticate(c.Request.Context(), c.GetHeader("Authorization"))
		if aerr != nil {
			abort(c, aerr)
			return
		}
		c.Set(claimsKey, claims)
		c.Request = c.Request.WithContext(ogauth.NewContext(c.Request.Context(), claims))
		c.Next()
	}
}

// Claims returns the verified claims, or nil outside Middleware.
func Claims(c *gin.Context) *ogauth.Claims {
	v, _ := c.Get(claimsKey)
	claims, _ := v.(*ogauth.Claims)
	return claims
}

func require(check ogauth.Check) gin.HandlerFunc {
	return func(c *gin.Context) {
		claims := Claims(c)
		if claims == nil {
			abort(c, &ogauth.AuthError{Status: 401, Code: "unauthenticated", Detail: "Send an access token in the Authorization header.", Challenge: "Bearer"})
			return
		}
		if aerr := check(claims); aerr != nil {
			abort(c, aerr)
			return
		}
		c.Next()
	}
}

// RequireRole, RequirePermission and RequireMFA mirror the net/http guards.
func RequireRole(role string) gin.HandlerFunc { return require(ogauth.RoleCheck(role)) }
func RequirePermission(permission string) gin.HandlerFunc {
	return require(ogauth.PermissionCheck(permission))
}
func RequireMFA() gin.HandlerFunc { return require(ogauth.MFACheck()) }
