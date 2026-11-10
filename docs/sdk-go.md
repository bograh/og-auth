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

## Admin API client

```go
admin, _ := ogauth.NewAdminClient("https://auth.example.com", os.Getenv("OGAUTH_API_KEY"))
u, err := admin.Users.Create(ctx, ogauth.CreateUserParams{Email: "ama@example.com", EmailVerified: true})
err = admin.Sessions.RevokeAllForUser(ctx, u.ID)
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
| New token (EdDSA signature check) | ~100 µs |

The PRD target is < 50 µs p99. Busy APIs see mostly repeat tokens, but a
cold token is slower than the target on this hardware. This is tracked as a
known gap.
