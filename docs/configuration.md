# Configuration

Og-Auth reads its settings in this order; later sources win:

1. Built-in defaults.
2. A YAML file, given with `og-auth serve -config og-auth.yaml` or the
   `OGAUTH_CONFIG` environment variable. The file is optional.
3. `OGAUTH_*` environment variables.

The full annotated reference is
[`server/og-auth.example.yaml`](../server/og-auth.example.yaml).

## Environment variables

Take the YAML path, upper-case it, replace dots with underscores and prefix
`OGAUTH_`:

| YAML key | Environment variable |
|---|---|
| `master_key` | `OGAUTH_MASTER_KEY` |
| `server.public_url` | `OGAUTH_SERVER_PUBLIC_URL` |
| `database.url` | `OGAUTH_DATABASE_URL` |
| `redis.url` | `OGAUTH_REDIS_URL` |
| `tokens.access_ttl` | `OGAUTH_TOKENS_ACCESS_TTL` |

A variable that is set but empty is ignored.

## Required settings

| Setting | Notes |
|---|---|
| `master_key` | Base64 of 32 random bytes: `openssl rand -base64 32` |
| `server.public_url` | Public base URL; becomes the token issuer. Must be `https` unless `env: development` |
| `database.url` | `postgres://…` |
| `redis.url` | `redis://…` or `rediss://…` |

The configuration is validated at startup. Every problem is reported at once,
naming the YAML key and the environment variable; secret values are never
printed.

## The master key

The master key encrypts signing keys, TOTP secrets and OAuth client secrets
before they are stored in PostgreSQL. Keep it out of the database and out of
version control, and back it up separately: without it, those values cannot be
decrypted and every signing key must be regenerated.

## Signing keys

On first start Og-Auth generates an active signing key and its successor. Both
are published at `/.well-known/jwks.json`.

```sh
og-auth keys rotate
```

retires the active key, activates the successor and stages a new one. Tokens
signed by the retired key keep verifying until they expire, because the
retired key stays in the JWKS for that long.

## Health endpoints

| Endpoint | Meaning |
|---|---|
| `GET /healthz` | The process is running. No dependencies are checked. |
| `GET /readyz` | `200` when PostgreSQL and Redis are reachable, otherwise `503`. |

## Landing page

`server.landing_page: true` (`OGAUTH_SERVER_LANDING_PAGE=true`) shows the
product landing page at `/`, with links into the dashboard. It is off by
default, so `/` on a self-hosted deployment answers 404 as before.

## Hosted mode

`saas.enabled: true` (`OGAUTH_SAAS_ENABLED=true`) lets anyone sign up on
the dashboard and create a workspace, and turns the landing page on.
`saas.max_workspaces_per_user` (default 3) caps how many workspaces one
account can create. See [saas.md](saas.md).

Billing (selling the Pro plan through Stripe, [billing.md](billing.md)) is
on when `saas.stripe.secret_key` is set:

| Setting | Meaning |
|---|---|
| `saas.stripe.secret_key` | A Stripe secret or restricted key. Set it with `OGAUTH_SAAS_STRIPE_SECRET_KEY`. Needs `saas.enabled`. |
| `saas.stripe.webhook_secret` | The webhook endpoint's signing secret (`whsec_...`). Required with billing. Set it with `OGAUTH_SAAS_STRIPE_WEBHOOK_SECRET`. |
| `saas.stripe.pro_price_id` | The recurring price Checkout sells for Pro (`price_...`). Required with billing. |
| `saas.stripe.api_base` | Stripe's API, `https://api.stripe.com` by default. Must use https in production; tests point it at a fake. |

## Background jobs

Email delivery, cleanup of expired sessions and tokens, audit-log
partitions and scheduled signing-key rotation (every
`tokens.key_rotation_interval`, default 90 days) run as background jobs on
a PostgreSQL-backed queue.

By default `og-auth serve` runs them in-process. For larger deployments,
set `worker.enabled: false` on the API nodes and run `og-auth worker`
separately.

## Email providers

| Setting | Meaning |
|---|---|
| `email.provider` | `smtp`, `ses`, `sendgrid`, `resend` or `postmark`. Empty means `smtp` when `email.smtp.host` is set, and no email otherwise. |
| `email.from` | The sender address. Required with any provider; the provider must have verified it. |
| `email.api_key` | The API key (SendGrid, Resend) or server token (Postmark). Set it with `OGAUTH_EMAIL_API_KEY`. |
| `email.ses.region` | The SES region, for example `eu-west-1`. |
| `email.ses.access_key_id`, `email.ses.secret_access_key` | An IAM key allowed `ses:SendEmail`. Set the secret with `OGAUTH_EMAIL_SES_SECRET_ACCESS_KEY`. |
| `email.ses.session_token` | Only for temporary credentials. |
| `email.smtp.*` | Host, port, username, password and `tls` (`none`, `starttls` or `tls`) for SMTP. |

The HTTP providers are called directly, with a 15-second timeout; failed
sends are retried by the email job. Error logs name the provider and the
HTTP status, never the recipient or the message.

## Email templates

Set `email.templates_dir` to override any built-in email. A template is a
set of files named after its kind: `<kind>.subject.txt`, `<kind>.txt` and
`<kind>.html`. The kinds are `verify_email`, `reset_password`,
`email_change`, `account_exists`, `password_changed` and `mfa_changed`.

Templates can use `{{.AppName}}`, `{{.Link}}`, `{{.Token}}`,
`{{.ExpiresIn}}` and `{{.Detail}}`. The HTML template is auto-escaped.

## Behind a reverse proxy

Set `security.trusted_proxies` to the proxies' CIDRs. Otherwise
`X-Forwarded-For` is ignored, and every request appears to come from the
proxy, so all users share one rate-limit bucket.

## Phase 2 settings

| Setting | Default | Meaning |
|---|---|---|
| `server.metrics_addr` | `:9090` | Prometheus `/metrics` listener; keep it internal. Empty disables it |
| `security.auto_link_verified_email` | `true` | Link a social sign-in to an existing account with the same address, when both sides have verified it |
| `security.new_device_alerts` | `true` | Email users after a sign-in from a new device and network |
| `security.webhook_allow_private` | `false` | Let webhooks reach internal addresses (development only; refused in production) |
| `audit.retention` | `8760h` | How long audit events are kept; `0` keeps them forever |
| `webauthn.rp_id` | public URL host | Passkey relying-party ID: a domain shared by the server and your apps (e.g. `example.com`) |
| `webauthn.rp_name` | `Og-Auth` | Name the browser shows when creating a passkey |

## Audit streaming

| Setting | Default | Meaning |
|---|---|---|
| `audit.stream_interval` | `30s` | How often sinks are sent new events |
| `audit.stream_lag` | `30s` | How old an event must be before it's sent |
| `audit.s3_instance_credentials` | `false` | Let S3 sinks without keys use the server's own AWS credentials. See [audit-streaming.md](audit-streaming.md). |

## SMS (one-time sign-in codes)

| Setting | Default | Meaning |
|---|---|---|
| `sms.provider` | empty | `twilio`, `vonage` or `messagebird`, or empty for no SMS (email codes still work) |
| `sms.from` | | The sending number in E.164 form; Vonage and MessageBird also take an alphanumeric sender ID (up to 11 characters) where the country allows one |
| `sms.allowed_prefixes` | empty | Calling codes texts may go to, comma-separated, such as `+233,+44`. Others are refused with `sms_country_not_allowed`. Empty allows all. |
| `sms.twilio.account_sid` | | Twilio account SID |
| `sms.twilio.auth_token` | | Twilio auth token. Set it with `OGAUTH_SMS_TWILIO_AUTH_TOKEN`. |
| `sms.vonage.api_key` | | Vonage API key |
| `sms.vonage.api_secret` | | Vonage API secret. Set it with `OGAUTH_SMS_VONAGE_API_SECRET`. |
| `sms.messagebird.access_key` | | MessageBird access key. Set it with `OGAUTH_SMS_MESSAGEBIRD_ACCESS_KEY`. |

An allowlist limits toll fraud (SMS pumping): attackers requesting codes to
expensive premium numbers.

## Tracing (OpenTelemetry)

Traces are off until `otel.endpoint` is set. They are exported over
OTLP/HTTP to a collector, or to any vendor that accepts OTLP.

| Setting | Default | Meaning |
|---|---|---|
| `otel.endpoint` | empty | OTLP/HTTP traces URL, e.g. `http://otel-collector:4318/v1/traces` |
| `otel.headers` | empty | `key=value,key2=value2` sent with every export, e.g. a vendor API key. Secret: set it with `OGAUTH_OTEL_HEADERS`. |
| `otel.sample_percent` | `100` | Share of new traces recorded. A request that arrives with a sampled W3C `traceparent` is always recorded. |
| `otel.service_name` | `og-auth` | The `service.name` resource attribute |

Spans cover each HTTP request (named by route, e.g. `POST
/v1/signin/password`), each SQL statement, each Redis command, and each
background job.

What spans carry is kept narrow on purpose:

- **HTTP spans:** method, route, path, status and client address. Never
  query strings, headers, cookies or bodies.
- **SQL spans:** the statement text. Never its parameters.
- **Redis spans:** the command name. Never its arguments.
- **Not instrumented:** calls out to identity providers and webhook
  endpoints, whose URLs can carry codes.

Client IP addresses do reach your tracing backend, so give traces the
same retention you use for logs.

## Session locations

Sessions can show an approximate location ("Accra, GH") next to the device
in `<UserProfile>`, `<SessionList>` and the dashboard. Locations come from
a local MaxMind database, so no address is ever sent to a third party.

| Setting | Default | Meaning |
|---|---|---|
| `geo.database_path` | empty | A GeoLite2-City or GeoIP2-City `.mmdb` file. Empty records no locations. |
| `geo.ip_retention` | `0` | Clear a session's IP address and location once it has been unused this long, e.g. `720h`. `0` keeps them for the session's lifetime. |

MaxMind's licence doesn't allow us to ship the database. Create a free
account, download GeoLite2-City (or use `geoipupdate`), and mount the file
into the container. Restart Og-Auth after updating it. The location is
looked up at sign-in and again when a session's address changes.
Private and loopback addresses have no location.

Audit events keep their IP addresses for `audit.retention`. That is
separate from `geo.ip_retention`.
