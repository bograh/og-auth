# Og-Auth: Product Requirements Document

| Field | Value |
|---|---|
| Product | Og-Auth |
| Document | Product Requirements Document (PRD) |
| Version | 0.1 (Draft) |
| Status | In review |
| Last updated | 2026-11-10 |
| Owner | _TBD_ |

---

## 1. Overview

Og-Auth is a self-hostable, developer-first authentication and user management platform. It ships as a Go server backed by PostgreSQL and Redis, with first-party SDKs (Go, TypeScript/JavaScript, React) and a React admin dashboard. It gives application teams secure sign-up and sign-in, user management, session management, and real-time session revocation without building or maintaining that infrastructure themselves.

### 1.1 Problem

Teams repeatedly rebuild authentication, and they usually get the hard parts wrong: refresh-token rotation, revoking sessions that are already issued, MFA, brute-force protection, and safe password storage. Hosted providers solve this but bring vendor lock-in, per-MAU pricing that scales badly, data-residency concerns, and limited control over the session model. Open-source alternatives often lack polished SDKs or treat revocation as an afterthought because they rely solely on stateless JWTs.

### 1.2 Vision

A single binary you can run anywhere that gives you hosted-provider ergonomics, with sessions as a first-class concept: every session is visible, attributable to a device, and revocable within seconds across every service that trusts Og-Auth.

### 1.3 Positioning

| | Og-Auth | Hosted IdPs (Auth0, Clerk) | DIY |
|---|---|---|---|
| Data ownership | Full (self-hosted) | Vendor | Full |
| Cost model | Infra only | Per MAU | Engineering time |
| Session revocation | First-class, near real-time | Varies | Usually weak |
| SDK quality | First-party Go/TS/React | Strong | None |
| Time to integrate | Hours | Hours | Weeks |

---

## 2. Goals and Non-Goals

### 2.1 Goals

1. Provide secure, standards-based authentication (password, magic link, OAuth/social, passkeys, MFA).
2. Treat sessions as stateful, inspectable, and revocable entities, with revocation propagated to resource servers in under 5 seconds (p99).
3. Ship idiomatic SDKs that let a developer protect a route or a React page in under 15 minutes.
4. Offer complete user management through an API and a React admin dashboard.
5. Be easy to self-host: one Go binary plus PostgreSQL and Redis, with Docker Compose and Helm charts.
6. Meet OWASP ASVS Level 2 controls for authentication and session management.

### 2.2 Non-Goals (for v1)

1. Acting as a full enterprise IdP (SAML IdP, SCIM provisioning). SAML SP and SCIM are considered for v2.
2. Fine-grained authorization / policy engine (e.g. Zanzibar-style ReBAC). Og-Auth provides roles and permissions claims only.
3. A managed SaaS offering. The initial focus is self-hosting.
4. Native mobile SDKs (iOS/Android). Planned post-v1; mobile apps can use the REST API and OAuth/PKCE meanwhile.
5. Customer identity analytics or marketing features.

---

## 3. Target Users and Personas

| Persona | Description | Primary needs |
|---|---|---|
| **App developer** ("Dana") | Full-stack engineer adding auth to a Go or Node backend with a React frontend | Fast integration, clear docs, typed SDKs, sensible defaults |
| **Platform / DevOps engineer** ("Kofi") | Runs infrastructure and deploys Og-Auth | Easy deploy, observability, horizontal scaling, backups, key rotation |
| **Security engineer** ("Ama") | Reviews auth posture and responds to incidents | Audit logs, forced revocation, MFA enforcement, configurable policies |
| **Support / admin operator** ("Yaw") | Handles user issues day to day | Dashboard to find users, reset MFA, revoke sessions, lock accounts |
| **End user** | Person signing in to an app built on Og-Auth | Smooth sign-in, device list, ability to sign out other devices |

---

## 4. Key Use Cases

1. A developer adds email/password and Google sign-in to a React app using `<OgAuthProvider>` and `useSession()`.
2. A Go API validates access tokens with the Go SDK middleware, with zero network calls on the hot path.
3. An end user views their active sessions ("Chrome on macOS, Accra, last active 2 min ago") and signs out a lost phone.
4. A security engineer revokes all sessions for a compromised account; every API rejects that user's tokens within seconds.
5. A user changes their password; all other sessions are revoked automatically.
6. An admin searches for a user, disables the account, and resets their MFA factors.
7. A backend service authenticates to another service with a machine-to-machine API key or client credentials.
8. A B2B app groups users into organizations with org-scoped roles.
9. A downstream system receives a webhook when a user is created, deleted, or a session is revoked.

---

## 5. Functional Requirements

Priority key: **P0** = MVP, **P1** = v1.0, **P2** = post-v1.

### 5.1 Authentication

| ID | Requirement | Priority |
|---|---|---|
| AUTH-1 | Email + password sign-up and sign-in | P0 |
| AUTH-2 | Email verification via signed, single-use, expiring link or OTP code | P0 |
| AUTH-3 | Password reset via single-use, expiring token; reset revokes all sessions | P0 |
| AUTH-4 | Magic link (passwordless email) sign-in | P1 |
| AUTH-5 | Email/SMS OTP sign-in (pluggable SMS provider) | P2 |
| AUTH-6 | OAuth 2.0 / OIDC social login: Google, GitHub, Microsoft, Apple | P0 (Google, GitHub), P1 (others) |
| AUTH-7 | Generic OIDC provider configuration (bring-your-own IdP) | P1 |
| AUTH-8 | Account linking: multiple identities (password, Google, GitHub) per user, with verified-email rules to prevent takeover | P1 |
| AUTH-9 | Passkeys / WebAuthn as primary or second factor | P1 |
| AUTH-10 | TOTP MFA (RFC 6238) with recovery codes | P0 |
| AUTH-11 | MFA enforcement policies: optional, required for all, required per role/org | P1 |
| AUTH-12 | Step-up authentication: require re-auth or MFA for sensitive actions, exposed as `auth_time` / `amr` / `acr` claims | P1 |
| AUTH-13 | Og-Auth as an OIDC provider (authorization code + PKCE, discovery, JWKS, userinfo) so third-party apps can "Sign in with Og-Auth" | P2 |
| AUTH-14 | SAML 2.0 SP for enterprise SSO | P2 |

### 5.2 User Management

| ID | Requirement | Priority |
|---|---|---|
| USR-1 | CRUD users via Admin API (create, read, update, soft-delete, hard-delete) | P0 |
| USR-2 | User profile fields: email, phone, display name, avatar URL, locale, plus custom `metadata` (public, private, and server-only JSON) | P0 |
| USR-3 | Search, filter, and paginate users (email, ID, status, created date, org, provider) | P0 |
| USR-4 | Account states: `active`, `unverified`, `locked`, `disabled`, `deleted` | P0 |
| USR-5 | Admin actions: disable/enable, force password reset, reset MFA, verify email, impersonate (audited, time-boxed) | P1 |
| USR-6 | Self-service endpoints: update profile, change email (with re-verification), change password, manage MFA factors, delete account | P0 |
| USR-7 | Bulk import (CSV/JSON) with support for existing bcrypt/argon2/scrypt hashes, upgraded on next login | P1 |
| USR-8 | Bulk export and GDPR data export per user | P1 |
| USR-9 | Right to erasure: hard delete with cascading removal and audit tombstone | P1 |
| USR-10 | Organizations (multi-tenancy): create orgs, invite members, org-scoped roles | P1 |
| USR-11 | Roles and permissions (RBAC) assigned globally or per org, emitted in token claims | P1 |

### 5.3 Sessions

A **session** represents one authenticated login on one device/client. It is the unit of revocation.

| ID | Requirement | Priority |
|---|---|---|
| SES-1 | Create a session on successful authentication, storing: user ID, client/app ID, device info (UA parsed), IP, approximate geo, auth methods used (`amr`), created/last-active/expires timestamps | P0 |
| SES-2 | Issue a short-lived **access token** (JWT, default 10 min) and a long-lived opaque **refresh token** (default 30 days, sliding) | P0 |
| SES-3 | Refresh token rotation on every use, with **reuse detection**: presenting a previously rotated token revokes the whole session family | P0 |
| SES-4 | Absolute session lifetime (default 90 days) and idle timeout (default 14 days), configurable per app | P0 |
| SES-5 | Browser mode: refresh token stored in `HttpOnly; Secure; SameSite=Lax` cookie scoped to the auth domain; access token kept in memory | P0 |
| SES-6 | Native/SPA-without-cookie mode: tokens returned in body for mobile/CLI clients | P0 |
| SES-7 | List sessions for current user (self-service) and for any user (admin) | P0 |
| SES-8 | Session metadata update on refresh (last active, IP), throttled to at most once per minute | P0 |
| SES-9 | Custom session claims via a configurable hook (e.g. add tenant ID) | P1 |
| SES-10 | Concurrent session limits per user or per app (e.g. max 5 devices), with oldest-evicted or deny policies | P2 |

### 5.4 Session Revocation

| ID | Requirement | Priority |
|---|---|---|
| REV-1 | Revoke a single session (self-service "sign out this device", admin) | P0 |
| REV-2 | Revoke all sessions for a user, optionally excluding the current one ("sign out everywhere else") | P0 |
| REV-3 | Automatic revocation triggers: password change/reset, MFA reset, account disable/delete, refresh-token reuse detected, email change | P0 |
| REV-4 | Revoke all sessions for an app/client, an org, or globally (emergency kill switch) | P1 |
| REV-5 | Revocation propagation to resource servers in < 5 s p99 when SDKs run in **strict mode** (see §6.4) | P0 |
| REV-6 | Revocation reasons recorded (`user_logout`, `admin`, `password_change`, `token_reuse`, `expired`, `policy`) and emitted in audit log and webhooks | P0 |
| REV-7 | Token introspection endpoint (RFC 7662) for services that cannot run an SDK | P1 |
| REV-8 | Signing key revocation/rotation that invalidates all tokens signed by a compromised key | P1 |

### 5.5 Machine-to-Machine Auth

| ID | Requirement | Priority |
|---|---|---|
| M2M-1 | API keys for server-side access to the Admin API, scoped by permission, hashed at rest, shown once at creation | P0 |
| M2M-2 | OAuth 2.0 client credentials grant for service-to-service tokens | P1 |
| M2M-3 | API key expiry, last-used tracking, and revocation | P0 |

### 5.6 Admin Dashboard (React)

| ID | Requirement | Priority |
|---|---|---|
| DASH-1 | Admin login (Og-Auth protects itself; MFA required for admins) | P0 |
| DASH-2 | Users list with search/filter; user detail view (profile, identities, MFA factors, sessions, audit trail) | P0 |
| DASH-3 | Session management: view and revoke sessions per user | P0 |
| DASH-4 | Application/client configuration: redirect URIs, allowed origins, token lifetimes, enabled providers | P0 |
| DASH-5 | Social/OIDC provider configuration | P0 |
| DASH-6 | Audit log viewer with filters and export | P1 |
| DASH-7 | Webhook management with delivery logs and replay | P1 |
| DASH-8 | Email template editor with preview | P1 |
| DASH-9 | Organizations, roles, and permissions management | P1 |
| DASH-10 | Basic analytics: sign-ups, sign-ins, MFA adoption, active sessions, failed logins | P2 |
| DASH-11 | Dashboard RBAC for operators: `owner`, `admin`, `support` (read + limited actions), `viewer` | P1 |

### 5.7 Hosted UI and Embeddable Components

| ID | Requirement | Priority |
|---|---|---|
| UI-1 | React components: `<SignIn />`, `<SignUp />`, `<UserButton />`, `<UserProfile />`, `<SessionList />`, `<MfaSetup />` | P0 (SignIn/SignUp/UserButton), P1 (others) |
| UI-2 | Theming via CSS variables and a `appearance` prop; headless hooks for fully custom UIs | P0 |
| UI-3 | Optional hosted pages (`/login`, `/signup`, `/reset`) served by the Go server for non-React apps | P1 |
| UI-4 | i18n with English shipped; translation files community-contributable | P1 |
| UI-5 | WCAG 2.1 AA accessibility for all components | P1 |

### 5.8 Webhooks and Events

| ID | Requirement | Priority |
|---|---|---|
| EVT-1 | Event types: `user.created`, `user.updated`, `user.deleted`, `user.locked`, `session.created`, `session.revoked`, `mfa.enrolled`, `mfa.removed`, `password.changed`, `org.member.added`, etc. | P1 |
| EVT-2 | Signed payloads (HMAC-SHA256 with timestamp, replay window of 5 min) | P1 |
| EVT-3 | At-least-once delivery with exponential backoff retries (up to 24 h) and dead-letter state | P1 |
| EVT-4 | Transactional outbox in PostgreSQL so events are never lost on crash | P1 |
| EVT-5 | Synchronous hooks (pre-sign-up, pre-token-issue) via HTTP callouts with timeout and fail-open/fail-closed config | P2 |

### 5.9 Audit Logging

| ID | Requirement | Priority |
|---|---|---|
| AUD-1 | Append-only audit log for all security-relevant events (logins, failures, revocations, admin actions, config changes) | P0 |
| AUD-2 | Each entry records actor, target, action, IP, user agent, request ID, timestamp, and result | P0 |
| AUD-3 | Configurable retention (default 365 days) with time-based partitioning | P1 |
| AUD-4 | Export/stream to external SIEM (JSON lines over HTTP, or S3-compatible storage) | P2 |

### 5.10 Email and Notifications

| ID | Requirement | Priority |
|---|---|---|
| NTF-1 | Pluggable email providers: SMTP (P0), Amazon SES, SendGrid, Resend, Postmark (P1) | P0/P1 |
| NTF-2 | Customizable templates (verification, magic link, reset, new device sign-in alert, MFA changes) | P0 |
| NTF-3 | New-device / new-location sign-in notification to the user | P1 |

---

## 6. System Architecture

### 6.1 Technology Stack

| Layer | Choice | Rationale |
|---|---|---|
| Core server | **Go** (1.23+) | Performance, single static binary, strong crypto stdlib |
| HTTP router | `chi` (or `net/http` ServeMux with Go 1.22 patterns) | Minimal, idiomatic, middleware-friendly |
| API contract | **OpenAPI 3.1** spec as source of truth; `oapi-codegen` for Go server stubs; generated TS client | Keeps SDKs and server in sync |
| Primary datastore | **PostgreSQL** (15+) | Source of truth for users, sessions, config, audit |
| DB access | `sqlc` + `pgx/v5` | Type-safe SQL without a heavy ORM |
| Migrations | `goose` (embedded in binary, run on boot or via CLI) | Simple, versioned, embeddable |
| Cache / ephemeral state | **Redis** (7+) | Session cache, revocation set, rate limits, OTP/nonce storage, pub/sub |
| Revocation fan-out | Redis Pub/Sub + SSE stream endpoint for SDKs | Low latency propagation |
| Background jobs | Postgres-backed queue (`river`) | Webhook delivery, emails, cleanup; transactional with app data |
| Password hashing | **argon2id** (`golang.org/x/crypto/argon2`) | OWASP-recommended |
| Tokens | JWT (EdDSA Ed25519 default, ES256 option) via `go-jose` or `golang-jwt` | Fast verification, small tokens |
| WebAuthn | `go-webauthn/webauthn` | Maintained, spec-compliant |
| OAuth/OIDC client | `golang.org/x/oauth2` + `coreos/go-oidc` | Standard libraries |
| Secrets encryption | Envelope encryption: AES-256-GCM data keys, master key from env / KMS (AWS KMS, GCP KMS, Vault) | Protects TOTP secrets, signing keys, provider secrets at rest |
| Frontend | **React** 18+ with TypeScript, Vite, TanStack Query, Tailwind | Dashboard + component library |
| Observability | OpenTelemetry (traces), Prometheus metrics, structured logs via `slog` | Vendor-neutral |
| Packaging | Docker images (distroless), Docker Compose, Helm chart | Easy self-hosting |
| Docs | Docusaurus or Mintlify-style site from Markdown | SDK guides and API reference |

### 6.2 High-Level Components

```mermaid
flowchart LR
  subgraph Clients
    RA[React App + @og-auth/react]
    MA[Mobile / CLI]
    DASH[Admin Dashboard]
  end

  subgraph OgAuth[Og-Auth Server - Go]
    API[Public Auth API]
    ADMIN[Admin API]
    JWKS[JWKS / Discovery]
    STREAM[Revocation Stream SSE]
    WORK[Background Workers]
  end

  subgraph Data
    PG[(PostgreSQL)]
    RD[(Redis)]
  end

  subgraph ResourceServers[Your Services]
    GO[Go API + og-auth-go]
    NODE[Node API + @og-auth/node]
  end

  RA --> API
  MA --> API
  DASH --> ADMIN
  API --> PG
  API --> RD
  ADMIN --> PG
  WORK --> PG
  WORK --> RD
  GO -- fetch keys --> JWKS
  NODE -- fetch keys --> JWKS
  GO -- subscribe --> STREAM
  NODE -- subscribe --> STREAM
  STREAM --> RD
```

The server is a single binary with modes selectable by flag (`og-auth serve`, `og-auth worker`, `og-auth migrate`, `og-auth admin create`), so small deployments run everything in one process while larger ones scale API and workers independently. The API tier is stateless and horizontally scalable.

### 6.3 Token and Session Model

| Artifact | Format | Lifetime (default) | Storage |
|---|---|---|---|
| Access token | JWT, signed (EdDSA) | 10 min | Client memory; never persisted server-side |
| Refresh token | Opaque, 256-bit random, sent as `rt_<id>.<secret>` | 30 days sliding, 90 days absolute | Client cookie/secure storage; server stores SHA-256 hash only |
| Session record | Row in `sessions` | Until revoked/expired | PostgreSQL, cached in Redis |
| Session ID (`sid`) | UUIDv7 | Session lifetime | Embedded in access token |

Access token claims: `iss`, `sub` (user ID), `aud` (app ID), `sid`, `iat`, `exp`, `jti`, `auth_time`, `amr`, `org_id` (if any), `roles`, `perms`, plus custom claims from hooks.

**Refresh flow**

1. Client sends refresh token to `POST /v1/token/refresh`.
2. Server looks up hash, checks session is active, not expired, not idle-timed-out.
3. If the token was already rotated (reuse), revoke the entire session and emit `session.revoked` with reason `token_reuse`.
4. Otherwise, mark the old token as rotated, issue a new refresh token in the same family, issue a new access token, and update `last_active_at`.
5. A short grace window (default 10 s) allows the previous token to be retried once to tolerate concurrent tabs and network races, returning the same new pair.

### 6.4 Revocation Design

Pure stateless JWTs cannot be revoked before expiry. Og-Auth addresses this with two SDK verification modes:

**Standard mode (default):** SDK verifies JWT signature and claims locally using cached JWKS. Revocation takes effect at most one access-token lifetime later (≤ 10 min). Zero network calls per request.

**Strict mode (opt-in):** SDK additionally maintains an in-memory set of revoked `sid`s (and user-level "revoked before" timestamps), populated by:

1. An initial snapshot from `GET /v1/revocations?since=…` on startup, containing revocations whose access tokens may still be live (i.e. revoked within the last access-token TTL).
2. A long-lived **Server-Sent Events** stream (`GET /v1/revocations/stream`) fed by Redis Pub/Sub, delivering new revocations in real time.
3. Fallback polling every 15 s if the stream disconnects, with a configurable fail-open/fail-closed policy if Og-Auth is unreachable beyond a threshold.

Because entries only need to live for one access-token TTL, the revoked set stays small (bounded by revocations per 10 minutes) and requires no database lookups on the request path.

**Server-side enforcement:** revoked sessions are marked in PostgreSQL (`revoked_at`, `revoked_reason`) and the `sid` is written to a Redis set with TTL = access-token lifetime. Refresh attempts on revoked sessions always fail, regardless of mode.

**User-level revocation:** "revoke all sessions" writes a `tokens_valid_after` timestamp for the user; SDKs reject any token for that `sub` with `iat` earlier than the timestamp. This avoids enumerating every session ID.

### 6.5 Data Model (Core Tables)

| Table | Key columns | Notes |
|---|---|---|
| `users` | `id` (UUIDv7), `email` (citext, unique per tenant), `email_verified_at`, `phone`, `display_name`, `status`, `public_metadata`, `private_metadata`, `tokens_valid_after`, `created_at`, `deleted_at` | Soft delete |
| `identities` | `id`, `user_id`, `provider` (`password`, `google`, `github`, `oidc:<id>`), `provider_subject`, `provider_email`, `raw_profile` | One user, many identities |
| `password_credentials` | `user_id`, `hash`, `algorithm`, `params`, `updated_at` | Supports legacy hash upgrade |
| `mfa_factors` | `id`, `user_id`, `type` (`totp`, `webauthn`, `recovery_codes`), `secret_encrypted`, `public_key`, `sign_count`, `name`, `last_used_at` | Secrets envelope-encrypted |
| `sessions` | `id`, `user_id`, `app_id`, `org_id`, `amr`, `ip`, `user_agent`, `device_label`, `geo`, `created_at`, `last_active_at`, `expires_at`, `idle_expires_at`, `revoked_at`, `revoked_reason` | Partial index on active sessions |
| `refresh_tokens` | `id`, `session_id`, `family_id`, `token_hash`, `parent_id`, `rotated_at`, `expires_at` | Reuse detection |
| `verification_tokens` | `id`, `user_id`, `purpose` (`email_verify`, `reset`, `magic_link`, `email_change`), `token_hash`, `expires_at`, `consumed_at` | Single-use |
| `apps` | `id`, `name`, `type` (`spa`, `web`, `native`, `m2m`), `redirect_uris`, `allowed_origins`, `token_settings`, `client_secret_hash` | Per-app config |
| `oauth_providers` | `id`, `type`, `client_id`, `client_secret_encrypted`, `scopes`, `enabled` | |
| `organizations` | `id`, `name`, `slug`, `metadata` | P1 |
| `memberships` | `org_id`, `user_id`, `role_id` | P1 |
| `roles`, `permissions`, `role_permissions` | | P1 |
| `api_keys` | `id`, `name`, `prefix`, `key_hash`, `scopes`, `expires_at`, `last_used_at`, `revoked_at` | |
| `signing_keys` | `kid`, `alg`, `private_key_encrypted`, `public_jwk`, `status` (`next`, `active`, `retired`, `revoked`), `created_at` | Rotation |
| `audit_events` | `id`, `occurred_at`, `actor_type`, `actor_id`, `action`, `target_type`, `target_id`, `ip`, `user_agent`, `request_id`, `result`, `details` | Range-partitioned by month |
| `webhook_endpoints`, `webhook_deliveries`, `outbox_events` | | P1 |

### 6.6 Redis Usage

| Key pattern | Purpose | TTL |
|---|---|---|
| `sess:{sid}` | Cached session status for refresh and introspection | 5 min |
| `revoked:sid` (sorted set, score = expiry) | Recently revoked session IDs | Pruned past access-token TTL |
| `revoked:user:{uid}` | `tokens_valid_after` cache | Access-token TTL |
| `rl:{scope}:{key}` | Sliding-window rate limit counters | Window length |
| `lockout:{uid}` | Failed attempt counter | 15 min |
| `otp:{id}`, `webauthn:challenge:{id}`, `oauth:state:{id}` | Short-lived challenges and nonces | 5–10 min |
| Pub/Sub `og:revocations` | Real-time revocation fan-out across API nodes | n/a |

Redis is treated as a cache and fan-out layer, never as the source of truth. If Redis is lost, the system recovers from PostgreSQL (revocation snapshots are rebuilt from `sessions.revoked_at`).

### 6.7 API Surface (v1, abbreviated)

All endpoints are versioned under `/v1`, JSON over HTTPS, with errors in RFC 9457 Problem Details format.

**Public auth API**

| Method | Path | Description |
|---|---|---|
| POST | `/v1/signup` | Email/password sign-up |
| POST | `/v1/signin/password` | Password sign-in (returns MFA challenge if required) |
| POST | `/v1/signin/magic-link` | Request magic link |
| GET | `/v1/oauth/{provider}/authorize` | Begin social login (PKCE + state) |
| GET | `/v1/oauth/{provider}/callback` | Social login callback |
| POST | `/v1/mfa/challenge/verify` | Complete MFA step |
| POST | `/v1/webauthn/register/begin` · `/finish` | Passkey registration |
| POST | `/v1/webauthn/login/begin` · `/finish` | Passkey sign-in |
| POST | `/v1/token/refresh` | Rotate refresh token |
| POST | `/v1/signout` | Revoke current session |
| POST | `/v1/password/forgot` · `/reset` | Password reset |
| POST | `/v1/email/verify` | Verify email |
| GET | `/v1/.well-known/jwks.json` | Public signing keys |
| GET | `/v1/.well-known/openid-configuration` | Discovery (P2 for full OIDC provider) |

**Current user (`/v1/me`)**

| Method | Path | Description |
|---|---|---|
| GET / PATCH | `/v1/me` | Read/update profile |
| POST | `/v1/me/password` | Change password (revokes other sessions) |
| GET | `/v1/me/sessions` | List my sessions |
| DELETE | `/v1/me/sessions/{sid}` | Revoke one of my sessions |
| DELETE | `/v1/me/sessions?except=current` | Sign out everywhere else |
| GET / POST / DELETE | `/v1/me/mfa/...` | Manage MFA factors |
| GET / DELETE | `/v1/me/identities/{id}` | Manage linked accounts |

**Admin API (API key or admin session required)**

| Method | Path | Description |
|---|---|---|
| GET / POST | `/v1/admin/users` | List/search, create |
| GET / PATCH / DELETE | `/v1/admin/users/{id}` | Read, update, delete |
| POST | `/v1/admin/users/{id}/disable` · `/enable` · `/reset-mfa` · `/force-reset` | Account actions |
| GET | `/v1/admin/users/{id}/sessions` | List user sessions |
| DELETE | `/v1/admin/users/{id}/sessions` | Revoke all sessions for user |
| DELETE | `/v1/admin/sessions/{sid}` | Revoke a session |
| POST | `/v1/admin/sessions/revoke` | Bulk revoke by app/org/filter |
| POST | `/v1/admin/introspect` | RFC 7662 token introspection |
| GET | `/v1/admin/revocations` · `/revocations/stream` | Revocation snapshot and SSE stream |
| CRUD | `/v1/admin/apps`, `/providers`, `/api-keys`, `/webhooks`, `/orgs`, `/roles` | Configuration |
| GET | `/v1/admin/audit-events` | Query audit log |
| POST | `/v1/admin/signing-keys/rotate` | Rotate signing key |

---

## 7. SDK Requirements

All SDKs are generated in part from the OpenAPI spec, then wrapped with hand-written ergonomic layers. They follow semantic versioning and support the two latest major Og-Auth server versions.

### 7.1 Go SDK (`github.com/og-auth/og-auth-go`)

| ID | Requirement | Priority |
|---|---|---|
| SDK-GO-1 | `Verifier` that validates access tokens locally with cached, auto-refreshed JWKS (honors `kid`, handles rotation) | P0 |
| SDK-GO-2 | `net/http` middleware plus adapters for `chi`, `gin`, `echo`, `fiber` | P0 (net/http, chi), P1 (others) |
| SDK-GO-3 | Strict mode with revocation stream subscription (§6.4) | P0 |
| SDK-GO-4 | Context helpers: `ogauth.FromContext(ctx) (*Claims, bool)`, `RequireRole`, `RequirePermission`, `RequireMFA` | P0 |
| SDK-GO-5 | Typed Admin API client (users, sessions, orgs, API keys) with retries and idempotency keys | P0 |
| SDK-GO-6 | Webhook signature verification helper | P1 |
| SDK-GO-7 | gRPC unary/stream interceptors | P2 |

```go
v, _ := ogauth.NewVerifier(ogauth.Config{
    Issuer:   "https://auth.example.com",
    Audience: "app_123",
    Strict:   true,
})
r.Use(v.Middleware())
r.With(ogauth.RequireRole("admin")).Get("/admin", handler)
```

### 7.2 TypeScript Core SDK (`@og-auth/js`)

| ID | Requirement | Priority |
|---|---|---|
| SDK-JS-1 | Framework-agnostic browser client: sign-in methods, sign-out, current session, token refresh scheduling | P0 |
| SDK-JS-2 | Automatic silent refresh before expiry; cross-tab coordination via `BroadcastChannel` to avoid refresh races | P0 |
| SDK-JS-3 | `fetch` wrapper that attaches access tokens and retries once on 401 after refresh | P0 |
| SDK-JS-4 | WebAuthn helpers | P1 |
| SDK-JS-5 | Tree-shakeable, < 15 kB gzipped, zero runtime dependencies beyond a JWT decoder | P0 |

### 7.3 React SDK (`@og-auth/react`)

| ID | Requirement | Priority |
|---|---|---|
| SDK-RE-1 | `<OgAuthProvider>` context provider | P0 |
| SDK-RE-2 | Hooks: `useSession()`, `useUser()`, `useSignIn()`, `useSignUp()`, `useSessions()`, `useOrganization()` | P0 (first four), P1 (others) |
| SDK-RE-3 | Guards: `<SignedIn>`, `<SignedOut>`, `<RequireRole>`, `<RedirectToSignIn>` | P0 |
| SDK-RE-4 | Prebuilt components (see §5.7) | P0/P1 |
| SDK-RE-5 | Next.js support: server-side session reading in App Router (server components, route handlers, middleware) | P1 |
| SDK-RE-6 | SSR-safe (no `window` access at import time) | P0 |

```tsx
<OgAuthProvider issuer="https://auth.example.com" appId="app_123">
  <SignedIn><Dashboard /></SignedIn>
  <SignedOut><SignIn /></SignedOut>
</OgAuthProvider>
```

### 7.4 Node.js Server SDK (`@og-auth/node`)

| ID | Requirement | Priority |
|---|---|---|
| SDK-NODE-1 | Token verification with JWKS caching and strict mode | P1 |
| SDK-NODE-2 | Express, Fastify, Hono middleware | P1 |
| SDK-NODE-3 | Typed Admin API client | P1 |

### 7.5 Future SDKs (P2)

Python (FastAPI/Django), iOS (Swift), Android (Kotlin), Flutter.

---

## 8. Security Requirements

| ID | Requirement |
|---|---|
| SEC-1 | Passwords hashed with argon2id (default m=64 MiB, t=3, p=2; tunable), with transparent rehash when parameters change |
| SEC-2 | Password policy: minimum 10 characters, max 128, no forced composition rules; check against breached passwords via HIBP k-anonymity API (configurable, offline list option) |
| SEC-3 | Rate limiting per IP, per account, and per endpoint (e.g. 5 sign-in attempts/min/account, 20/min/IP), returning `429` with `Retry-After` |
| SEC-4 | Progressive account lockout with exponential backoff; lockout does not reveal account existence |
| SEC-5 | Account enumeration protection: uniform responses and timing for sign-in, sign-up, and reset flows |
| SEC-6 | All tokens (refresh, reset, verification, API keys) are high-entropy random values stored only as hashes; compared in constant time |
| SEC-7 | Cookies: `HttpOnly`, `Secure`, `SameSite=Lax` (configurable to `Strict`), `__Host-` prefix where possible |
| SEC-8 | CSRF protection on cookie-authenticated state-changing endpoints (Origin/Referer check plus double-submit token) |
| SEC-9 | Strict CORS allowlist per app; exact-match redirect URI validation (no wildcards in production) |
| SEC-10 | OAuth flows use PKCE (S256), `state`, and `nonce`; ID tokens fully validated |
| SEC-11 | Signing keys rotated on a schedule (default 90 days) with overlap: publish `next` key in JWKS before activation, keep `retired` keys until all tokens expire |
| SEC-12 | Secrets at rest (TOTP seeds, OAuth client secrets, private keys) encrypted with envelope encryption |
| SEC-13 | TLS required in production; HSTS on hosted pages |
| SEC-14 | Security headers on hosted UI and dashboard: CSP, `X-Content-Type-Options`, `Referrer-Policy`, frame-ancestors |
| SEC-15 | Admin dashboard requires MFA; admin actions are audited; impersonation is time-boxed and visible to the user |
| SEC-16 | Dependency scanning (govulncheck, npm audit), SAST in CI, and third-party penetration test before v1.0 GA |
| SEC-17 | Coordinated vulnerability disclosure policy and `SECURITY.md` |
| SEC-18 | Align with OWASP ASVS v4 Level 2 (sections V2 Authentication, V3 Session Management) and NIST SP 800-63B guidance |

---

## 9. Non-Functional Requirements

### 9.1 Performance

| Metric | Target |
|---|---|
| Local token verification in SDK (Go) | < 50 µs p99 |
| Sign-in (password, excluding argon2 cost) | < 100 ms p99 server time |
| Token refresh | < 30 ms p99 |
| Revocation propagation (strict mode) | < 5 s p99, < 1 s p50 |
| Admin user search (1M users) | < 300 ms p95 |
| Throughput per API node (4 vCPU) | ≥ 2,000 refreshes/s |

### 9.2 Scalability

1. Support 10M users and 1M concurrently active sessions on a single primary PostgreSQL with read replicas.
2. API nodes are stateless and scale horizontally behind a load balancer.
3. Revocation stream supports ≥ 1,000 concurrently connected SDK instances per API node.

### 9.3 Availability and Resilience

1. Target 99.95% availability for token refresh and JWKS endpoints in a recommended HA deployment.
2. Resource servers keep verifying tokens if Og-Auth is down (standard mode), since verification is local.
3. Graceful degradation if Redis is unavailable: rate limiting falls back to in-memory per node, revocations are read from PostgreSQL, and an alert fires.
4. Zero-downtime migrations (expand/contract pattern) and rolling deploys.

### 9.4 Observability

1. Prometheus metrics: sign-in success/failure by method, refresh rate, revocations by reason, token reuse detections, rate-limit hits, webhook delivery lag, DB/Redis latency.
2. OpenTelemetry traces across HTTP handlers, DB, and Redis.
3. Structured JSON logs with request IDs; no secrets or tokens ever logged (enforced by log redaction and tests).
4. Health endpoints: `/healthz` (liveness), `/readyz` (DB + Redis reachable).

### 9.5 Compliance and Privacy

1. GDPR support: data export, erasure, configurable data retention.
2. IP and geo data retention configurable; geo lookup via local MaxMind GeoLite2 database (no third-party calls).
3. Audit log immutability (no update/delete through the API).

### 9.6 Developer Experience

1. Time to first protected route: under 15 minutes following the quickstart.
2. `docker compose up` brings up Og-Auth, PostgreSQL, Redis, Mailpit (local email), and the dashboard.
3. Every API endpoint documented with examples; SDK reference docs auto-generated.
4. CLI (`og-auth`) for migrations, creating the first admin, rotating keys, and exporting users.

---

## 10. Configuration and Deployment

1. Configuration via YAML file with environment variable overrides (`OGAUTH_*`), validated on startup with clear error messages.
2. Multi-tenant mode (multiple isolated "projects" per deployment) is a P2 consideration; v1 is one project per deployment with multiple apps.
3. Deliverables: multi-arch Docker images (amd64/arm64), Docker Compose example, Helm chart, Terraform example for AWS (RDS + ElastiCache + ECS/EKS).
4. Backups are the operator's responsibility via standard PostgreSQL tooling; docs provide a reference procedure.
5. Testing infrastructure: unit tests, integration tests using `testcontainers-go` for PostgreSQL and Redis, Playwright end-to-end tests for React components and dashboard, and fuzz tests for token parsing.

---

## 11. Release Plan

### Phase 0: Foundations (weeks 1–3)
Repository structure (monorepo: `/server`, `/sdks/go`, `/sdks/js`, `/sdks/react`, `/dashboard`, `/docs`), OpenAPI spec draft, database schema and migrations, CI/CD, config loading, signing key management, Docker Compose.

### Phase 1: MVP (weeks 4–10)
Email/password auth, email verification, password reset, TOTP MFA, Google and GitHub OAuth, sessions with refresh rotation and reuse detection, single/all-session revocation with strict-mode stream, `/me` endpoints, Admin API for users and sessions, API keys, audit log, Go SDK, JS + React SDKs with `<SignIn>`/`<SignUp>`/`<UserButton>`, minimal admin dashboard (users, sessions, apps, providers), quickstart docs.

**Exit criteria:** an example Go + React app integrates end-to-end; revocation propagates < 5 s in strict mode; internal security review passed.

### Phase 2: v1.0 GA (weeks 11–18)
Magic links, passkeys/WebAuthn, account linking, organizations and RBAC, webhooks with outbox, Node SDK, Next.js support, remaining React components, introspection endpoint, bulk import/export, email template editor, dashboard RBAC, Helm chart, external penetration test.

### Phase 3: Post-v1
OIDC provider mode, SAML SP, SCIM, pre-sign-up / pre-token hooks, concurrent session limits, analytics, SIEM streaming, mobile SDKs, Python SDK, multi-project tenancy.

---

## 12. Success Metrics

| Metric | Target (6 months post-GA) |
|---|---|
| Median time from `docker compose up` to first protected route | < 15 min |
| GitHub stars / community adoption | _TBD by team_ |
| Production deployments reporting via opt-in telemetry | _TBD_ |
| Revocation propagation p99 in strict mode | < 5 s |
| Critical/high security vulnerabilities open > 7 days | 0 |
| SDK integration issues per release | Trending down |
| Docs satisfaction (feedback widget) | ≥ 80% helpful |

---

## 13. Risks and Mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Security flaw in auth flows | Critical | Use vetted libraries, threat modeling per feature, fuzzing, external pentest, bug bounty post-GA |
| Revocation stream overload with many SDK instances | High | Bounded fan-out per node, SSE with compression, polling fallback, horizontal scaling |
| Refresh race conditions across tabs/devices causing false reuse detection | Medium | Grace window for rotated tokens, cross-tab coordination in JS SDK |
| Redis outage | Medium | Redis is non-authoritative; PostgreSQL fallback paths and alerts |
| Scope creep toward full enterprise IdP | Medium | Strict non-goals for v1; P2 backlog |
| Email deliverability problems blocking verification | Medium | Multiple provider adapters, DKIM/SPF guidance in docs |
| SDK drift from server API | Medium | OpenAPI as single source of truth, contract tests in CI |

---

## 14. Open Questions

1. **License:** Apache 2.0, MIT, or a source-available license (e.g. to support a future hosted offering)?
2. **Default verification mode:** should SDKs default to strict mode for maximum safety, or standard mode for simplicity?
3. **Multi-project tenancy:** is it needed in v1 for agencies or platform builders?
4. **SMS provider:** which providers (Twilio, Africa's Talking, Vonage) for OTP, and is SMS in scope given SIM-swap risk?
5. **Hosted UI vs. components-only:** is the Go-served hosted login page required for v1, or can non-React apps wait?
6. **Org model:** single org per session (switchable) or multiple orgs in claims?
7. **Data residency:** do we need region-pinned deployments or per-user region routing in the future?
8. **Telemetry:** opt-in anonymous usage telemetry, or none at all?

---

## 15. Glossary

| Term | Definition |
|---|---|
| **Session** | A single authenticated login on one device/client, identified by `sid`; the unit of revocation |
| **Access token** | Short-lived signed JWT presented to resource servers |
| **Refresh token** | Long-lived opaque token used only with Og-Auth to obtain new access tokens |
| **Token family** | Chain of refresh tokens produced by rotation within one session |
| **Reuse detection** | Revoking a session when an already-rotated refresh token is presented, indicating theft |
| **Strict mode** | SDK verification mode that checks a locally synced revocation list in addition to the JWT signature |
| **JWKS** | JSON Web Key Set; the public keys resource servers use to verify tokens |
| **amr** | Authentication Methods References claim (e.g. `pwd`, `otp`, `hwk`) |
| **Resource server** | Your API or service that accepts Og-Auth access tokens |
