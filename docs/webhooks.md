# Webhooks

Og-Auth calls your endpoints when users, sessions and organizations change.

## Events

| Event | When |
|---|---|
| `user.created` | Sign-up (password, magic link, social), Admin API create, or import |
| `user.updated` | A profile change, email verification, an email change, or an admin edit |
| `user.deleted` | Soft or hard delete |
| `user.locked` | An admin locked or disabled the account, or sign-in lockout kicked in |
| `session.created` | Any sign-in, including support impersonation |
| `session.revoked` | Sign-out, admin revocation, password change, refresh-token reuse, MFA change, org removal |
| `mfa.enrolled` / `mfa.removed` | An authenticator app or passkey added or removed |
| `password.changed` | Changed by the user, or reset |
| `identity.linked` / `identity.unlinked` | A social account added to, or removed from, an account |
| `org.created` / `org.deleted` | Organizations created or deleted |
| `org.member.added` / `org.member.updated` / `org.member.removed` | Membership changes |
| `webhook.test` | Sent from the dashboard's "Send test event" button |

Subscribe an endpoint to specific types, or leave the list empty to get all
of them.

## Payload

```json
{
  "id": "0192f0c4-…",
  "type": "user.created",
  "created_at": "2026-11-10T12:00:00Z",
  "data": { "user": { "id": "…", "email": "ama@example.com", "email_verified": true, "status": "active" } }
}
```

Payloads never contain password hashes, MFA secrets, tokens, or private or
server metadata.

## Verifying signatures

Every request carries these headers:

```
Og-Auth-Signature: t=1794312227,v1=5f8c…
Og-Auth-Webhook-Id: <event id>
```

The `v1` value is the hex HMAC-SHA256 of `"<t>.<raw body>"`, keyed with the
endpoint's signing secret (`whsec_…`). The secret is shown once, when the
endpoint is created or the secret is rotated.

To check a delivery:

1. Recompute the HMAC over the raw body, before JSON parsing.
2. Compare it in constant time.
3. Reject anything older than 5 minutes.

The SDKs do all three:

```go
ev, err := ogauth.ParseWebhook(r, os.Getenv("OGAUTH_WEBHOOK_SECRET"))
```

```ts
const ev = await verifyWebhook(secret, req.headers["og-auth-signature"], rawBody);
```

## Delivery

- **Never lost.** Events are written in the same database transaction as
  the change that caused them (a transactional outbox). An event is never
  lost on a crash, and never announced for a change that rolled back.
- **At least once.** Deliveries are retried with exponential backoff (30 s
  up to 2 h between attempts) for 24 hours, then marked `dead`. Use the
  event `id` to make your handling idempotent.
- **Answer fast.** Any 2xx response counts as success. Reply within 10
  seconds and do slow work in the background.
- **Inspect and replay.** The dashboard shows each endpoint's recent
  deliveries with status codes and errors. Any delivery can be replayed.

## Internal addresses are refused

Webhook requests are never sent to loopback, private (RFC 1918), link-local
(including cloud metadata at 169.254.169.254), CGNAT or similar addresses.
The check runs on the address actually dialled, after DNS resolution, and
redirects are not followed. This stops a webhook being used to probe your
internal network.

`security.webhook_allow_private: true` lifts the restriction for local
development. It is refused when `env` is `production`.
