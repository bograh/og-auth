# Operations

## Operators and roles

Only operators can sign in to the dashboard and use the Admin API with
their session. Every operator must have two-step verification turned on.

| Role | Can |
|---|---|
| owner | Everything, including managing operators |
| admin | Everything except managing operators and signing keys |
| support | Look up users and sessions, take account actions (disable, reset two-step, force password reset), read the audit log |
| viewer | Read only |

- Create the first owner with `og-auth admin create -email …`.
- Change roles from a user's page or the Operators page.
- The last owner cannot be demoted.
- API keys are separate. They carry explicit scopes, and a key can only
  mint keys with scopes it holds itself.

## Account actions

| Action | Effect |
|---|---|
| Disable / enable | Signs the user out everywhere |
| Reset two-step | Removes authenticator apps, passkeys and recovery codes, and signs them out |
| Force password reset | Removes the password, signs them out, and emails a reset link valid for 24 hours |
| Start support session (impersonate) | Opens a support session as the user |

Impersonation:

- **Who can:** signed-in operators only, never API keys, and never as
  another operator.
- **Time-boxed:** at most 60 minutes, with the reason audited.
- **Visible:** the user sees a "Support session" in their device list, and
  the token carries an `act` claim naming the operator.
- **Restricted:** password, email and two-step changes are refused inside
  the session.
- **Opening the app:** on the user page, "Start support session" asks for
  an app, a reason and a duration (operators holding `users:impersonate`).
  - **Browser apps:** you get a link that works once, within two minutes.
    Open it in a private window. It sets the session's cookie there and
    goes to the redirect URI you chose, so your own dashboard session
    (same server, same cookie) isn't replaced.
  - **Other apps:** you get the tokens, for a development build.
  - **Ending it:** "End session now" revokes it before it expires.
- **API:** `POST /v1/admin/users/{id}/impersonate` with `app_id`, `reason`,
  `minutes` and, for a browser app, `redirect_uri`. The response then
  carries `handoff_url`.

## Emergencies

- **A compromised account:** use "Sign out everywhere" on the user page.
- **A compromised app:** `POST /v1/admin/sessions/revoke {"app_id": …}`.
- **A compromised signing key:** Security → Revoke. The key leaves the
  JWKS at once. Strict-mode SDKs drop it within seconds; others at their
  next JWKS refresh (5 minutes).
- **Everything (the kill switch):** Security → "Sign everyone out". It
  revokes every session and records an instant before which no token is
  valid. Strict-mode SDKs enforce that instant immediately. People can
  sign in again straight away, and API keys keep working.
  - It applies to the current project. Owners can also sign out every
    project at once; see [projects.md](projects.md).

## Metrics

Prometheus metrics are served at `/metrics` on `server.metrics_addr`
(default `:9090`). Keep that port internal.

| Metric | Measures |
|---|---|
| `ogauth_http_requests_total`, `ogauth_http_request_duration_seconds` | HTTP requests, labelled by route pattern |
| `ogauth_sign_ins_total{method,result}` | Sign-ins |
| `ogauth_token_refreshes_total` | Refreshes |
| `ogauth_refresh_token_reuse_total` | Refresh-token reuse; alert on any |
| `ogauth_revocations_total{reason}` | Revocations |
| `ogauth_rate_limited_total{scope}` | Rate-limit hits |
| `ogauth_webhook_deliveries_total{outcome}`, `ogauth_webhook_delivery_lag_seconds` | Webhook delivery |
| `ogauth_dependency_ping_seconds{dependency}` | PostgreSQL and Redis latency |
| `ogauth_revocation_streams` | Connected strict-mode SDKs |

## Import and export

- **Import** keeps argon2id, bcrypt and scrypt hashes, and upgrades them
  to argon2id at the user's next sign-in. Existing addresses are skipped,
  never overwritten.
  - **Small batches** (`POST /v1/admin/users/import`): up to 1,000 users
    as JSON, imported within the request.
  - **Large migrations** (`POST /v1/admin/user-imports`, or Users →
    Import in the dashboard): up to 100,000 users as JSON or CSV,
    imported by a background job. The file's shape is checked at once;
    then follow `GET /v1/admin/user-imports/{id}` for progress and the
    error report (the first 1,000 failed rows). The uploaded rows are
    stored encrypted until the job finishes, then deleted. If a worker
    stops, the job carries on from the last saved batch.
  - **CSV columns:** `email` (required), `email_verified`,
    `display_name`, `phone`, `locale`, `created_at` (RFC 3339),
    `password_algorithm` with `password_hash`, and `public_metadata`,
    `private_metadata` and `server_metadata` as JSON objects. A CSV export
    can be imported as it is: its `id` and `status` columns are ignored,
    and deleted users are reported and skipped.
- **Export** (`GET /v1/admin/users/export?format=jsonl|csv`): streams
  every user, with no hashes or secrets. CSV cells are protected against
  formula injection.
- **GDPR access requests:** `GET /v1/admin/users/{id}/export`, or the
  user's own "Download my data" (`GET /v1/me/export`).
- **Erasure:** `DELETE /v1/admin/users/{id}?hard=true`.

## Retention

| Data | Kept for |
|---|---|
| Audit log | `audit.retention` (default 365 days). Old monthly partitions are dropped; individual rows can never be changed or deleted. |
| Expired sessions, tokens and webhook events | 30 days |

## Analytics

The dashboard's Analytics page shows the current project's figures. So does
`GET /v1/admin/analytics?days=30&tz=Europe/Berlin&app_id=…` (scope
`users:read`):

- **Per day** in the time zone (UTC by default): sign-ups, sign-ins and
  failed sign-ins, for the whole project or one app. Accounts created by
  admins, SCIM or imports belong to no app, so they count only under the
  whole project.
- **Retention cohorts:** for each of the last `weeks` (default 8) sign-up
  weeks, starting on Mondays, how many of those users signed in or
  refreshed a session in each week after. Activity is recorded per UTC day.
- **Totals:** users, two-step adoption, live sessions, and users active
  in the last 30 days.

These figures are counted into their own tables as events happen, apart
from the audit log, so `audit.retention` doesn't limit them. They're kept
for 400 days. They hold user IDs and counts, nothing else about a user,
and a user's activity days go when the user is deleted.
