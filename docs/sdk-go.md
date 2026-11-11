# Go SDK

`github.com/og-auth/og-auth-go` verifies access tokens, protects HTTP routes
and calls the Admin API. It uses only the standard library.

## Verifying tokens

```go
v, err := ogauth.NewVerifier(ctx, ogauth.Config{
    Issuer:   "https://auth.example.com",
    Audience: "<app id>",
})
```

`NewVerifier` downloads the public keys once and refreshes them in the
background. It fails fast if the issuer is unreachable at startup.

`v.Verify(ctx, token)` returns `*Claims` or an error:

| Error | Meaning |
|---|---|
| `ErrInvalidToken` | Malformed, bad signature, wrong issuer or app, expired |
| `ErrRevoked` | The session, or all of the user's sessions, was revoked (strict mode) |
| `ErrRevocationUnavailable` | Strict mode has lost contact with Og-Auth for longer than `MaxStaleness` |

A token for a different app of the same Og-Auth server is rejected unless
you set `AnyAudience`.

## Standard and strict mode

| | Standard (default) | Strict |
|---|---|---|
| Network on the request path | None | None |
| A revoked session stops working | When its access token expires (≤ 10 min) | Within seconds (measured: about 10 ms) |
| Needs | Nothing | An API key with `revocations:read` |
| If Og-Auth is down | Keeps verifying | Rejects tokens after `MaxStaleness` (60 s), unless `FailOpen` |

Strict mode keeps a small in-memory list of recent revocations. It is
filled by a live event stream from Og-Auth, with polling as a fallback.

## Middleware

`v.Middleware()` has the standard `func(http.Handler) http.Handler` shape, so
it works with `net/http`, chi's `r.Use`, and any compatible router.

| Response | When |
|---|---|
| `401` with `WWW-Authenticate` | The token is missing, invalid, expired or revoked |
| `503` with `Retry-After` | Strict mode can't confirm revocation state |

Use the helpers after the middleware:

```go
r.With(ogauth.RequireRole("admin")).Get("/admin", h)
r.With(ogauth.RequirePermission("billing:write")).Post("/invoices", h)
r.With(ogauth.RequireMFA()).Post("/payouts", h)
```

## Other frameworks

Adapters live in their own modules, so the core SDK keeps zero
dependencies:

```go
import ginogauth "github.com/og-auth/og-auth-go/gin"     // r.Use(ginogauth.Middleware(v)); ginogauth.Claims(c)
import echoogauth "github.com/og-auth/og-auth-go/echo"   // e.Use(echoogauth.Middleware(v)) (Echo v5)
import fiberogauth "github.com/og-auth/og-auth-go/fiber" // app.Use(fiberogauth.Middleware(v)) (Fiber v3)
```

Each adapter provides `RequireRole`, `RequirePermission` and `RequireMFA`.

### gRPC

```go
import grpcogauth "github.com/og-auth/og-auth-go/grpc"

srv := grpc.NewServer(
	grpc.ChainUnaryInterceptor(grpcogauth.UnaryServerInterceptor(v,
		grpcogauth.WithPublicMethods("/grpc.health.v1.Health/Check"),
		grpcogauth.WithMethodChecks("/billing.v1.Billing/Refund", ogauth.PermissionCheck("billing:refund")),
	)),
	grpc.ChainStreamInterceptor(grpcogauth.StreamServerInterceptor(v)),
)
// in a handler: claims, _ := ogauth.FromContext(ctx)

// clients:
conn, _ := grpc.NewClient(addr, grpc.WithTransportCredentials(creds),
	grpc.WithPerRPCCredentials(grpcogauth.Token(func(ctx context.Context) (string, error) { return userToken, nil })))
```

The interceptors map failures to gRPC status codes:

| Failure | Code |
|---|---|
| Missing or invalid token | `Unauthenticated` |
| A check fails | `PermissionDenied` |
| Strict mode can't reach Og-Auth | `Unavailable` |

The client credentials refuse to send tokens over connections without TLS.

## More guards and claims

| Guard | Allows |
|---|---|
| `RequireRecentAuth(5*time.Minute)` | Sessions that authenticated recently (step-up). On refusal, the client calls `POST /v1/me/reauthenticate` and retries |
| `RequireOrg()` | Tokens acting for an organization |
| `RejectImpersonation()` | Anything except support sessions |

Claims also carry `ACR` (`aal2` after a second factor), `OrgID`, `Roles`,
`Permissions` and `ActorID` (set when an operator is impersonating; see
`Claims.Impersonated()`).

In strict mode, the emergency kill switch and signing-key revocations are
enforced too.

## Testing your handlers

`ogauthtest.NewServer(t)` is a fake Og-Auth. It publishes keys and mints
tokens with any claims you like:

```go
srv := ogauthtest.NewServer(t)
h := srv.Verifier(t).Middleware()(myHandler)
req.Header.Set("Authorization", "Bearer "+srv.Token(ogauthtest.Claims{Roles: []string{"admin"}}))
```

## Webhooks

`ogauth.ParseWebhook(r, secret)` verifies the signature and timestamp, then
decodes the event. See [webhooks.md](webhooks.md).

## Admin API client

```go
admin, _ := ogauth.NewAdminClient("https://auth.example.com", os.Getenv("OGAUTH_API_KEY"))
u, err := admin.Users.Create(ctx, ogauth.CreateUserParams{Email: "ama@example.com", EmailVerified: true})
err = admin.Sessions.RevokeAllForUser(ctx, u.ID)
org, err := admin.Orgs.Create(ctx, "Acme", "acme", nil)
res, err := admin.Introspect(ctx, token) // exact, but a network call
acme := admin.ForProject("acme")           // act in another project (projects:manage)
```

Network errors, `429` and `5xx` are retried with backoff. Create calls send
an `Idempotency-Key`, so a retry never creates a duplicate. Errors are
`*ogauth.APIError`, carrying the status, the machine-readable `Code` and
per-field messages.

## Performance

On a laptop (go test -bench):

| | Time per verification |
|---|---|
| Repeat token (signature cached) | ~3 µs |
| New token (EdDSA signature check) | ~70–120 µs |
| The Ed25519 check alone (`BenchmarkSignatureOnly`) | ~70–110 µs |

Nearly all of a new token's time is the Ed25519 signature check in Go's
standard library; parsing and the claim checks add a few microseconds and
17 allocations (a test keeps it under 20). So the PRD's < 50 µs target
depends on the CPU: compare `BenchmarkSignatureOnly` on your servers. Busy
APIs mostly see repeat tokens, which are cached.

## Machine tokens

To accept client credentials tokens from services, set
`AcceptMachineTokens` and check scopes with `RequireScope` (or
`ScopeCheck` for gRPC). To get such tokens, use `ogauth.ClientCredentials`.
See [machine-to-machine.md](machine-to-machine.md).
