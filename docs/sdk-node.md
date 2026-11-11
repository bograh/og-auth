# Node.js SDK

`@og-auth/node` verifies tokens using only Web Crypto. It runs on Node 20+,
Bun, Deno and edge runtimes.

```ts
import { createVerifier, expressAuth, requireRole } from "@og-auth/node";

const verifier = await createVerifier({
  issuer: "https://auth.example.com",
  audience: process.env.OGAUTH_APP_ID,
  strict: true,                      // revocations within seconds
  apiKey: process.env.OGAUTH_API_KEY, // revocations:read
});

app.use("/api", expressAuth(verifier));
app.get("/api/admin", expressAuth(verifier, requireRole("admin")), handler);
// req.ogauth is the verified claims
```

## Middleware

| Framework | Usage |
|---|---|
| Express | `expressAuth(verifier, ...checks)` |
| Fastify | `fastify.addHook("preHandler", fastifyAuth(verifier))` |
| Hono | `app.use("/api/*", honoAuth(verifier))`, then `c.get("ogauth")` |

The checks are `requireRole`, `requirePermission`, `requireMFA` and
`requireRecentAuth(seconds)` (step-up).

Strict mode behaves like the Go SDK's:

- **Snapshot and stream:** it loads a snapshot of recent revocations, then
  keeps a live stream open.
- **Fallback:** it polls if the stream drops.
- **Kill switch and key revocation:** both are honoured.
- **Losing contact:** past `maxStalenessMs` it rejects tokens with
  `revocation_unavailable`, which the middleware answers as 503. Set
  `failOpen` to keep accepting them instead.

## Admin API

```ts
const admin = new AdminClient({ issuer, apiKey });
await admin.users.create({ email: "ama@example.com", email_verified: true });
await admin.sessions.revokeAllForUser(userId);
await admin.forProject("acme").users.get(userId); // another project (projects:manage)
```

Calls are retried on network errors, 429 and 5xx. POSTs carry one
Idempotency-Key across all retries.

## Webhooks

`verifyWebhook(secret, signatureHeader, rawBody)` returns the event or
throws. See [webhooks.md](webhooks.md).

## Machine tokens

To accept client credentials tokens from services, turn on `acceptMachineTokens` and check scopes (`requireScope`). See [machine-to-machine.md](machine-to-machine.md).
