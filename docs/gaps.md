# Known gaps

Things that fall short of [PRD.md](../PRD.md), or that we chose to defer,
with enough context to pick them up later. Each gap has a stable ID; when
one is closed, move it to [Closed](#closed) with the commit that fixed it.

Severity:

- **High:** a PRD requirement or security property is not met.
- **Medium:** a promised feature is missing or partial.
- **Low:** polish, or a performance target missed by a small margin.

## Open

### GAP-004: External penetration test not done

- **Severity:** High (a release requirement, not a code gap)
- **PRD:** SEC-16 (third-party penetration test before v1.0 GA); Phase 2
  plan.
- **Status:** Only internal testing so far: automated security tests in the
  suites, and fuzzing of token parsing and decryption.
- **Next steps:** Engage an external tester against a staging deployment
  built from the v1.0 release candidate. Fix and retest findings before GA.

### GAP-018: Performance targets not confirmed

- **Severity:** Medium
- **PRD:** §9.1.
- **Status:** k6 scenarios and a local runner exist (`load/`). The first
  laptop results are in [performance.md](performance.md); they found and
  fixed a pool deadlock. Refresh reached 260–430/s with p99 above 1 s, on
  a machine where the server shared CPU with PostgreSQL, Redis and k6. That
  says little about the 2,000/s, 30 ms target either way. Since then a
  refresh makes five database round trips instead of twelve
  (`TestRefreshRoundTrips` holds it there), and admin user search with a
  million users stays under 140 ms p95 on the same laptop, within the
  300 ms target.
- **Next steps:**
  1. Run the load suite against a reference deployment (4 vCPU API node,
     managed PostgreSQL and Redis, k6 on separate machines), and record
     the results, including refresh after the round-trip cut.
  2. Repeat `TestUserSearchAtScale` there.
  3. Run the Go SDK's `BenchmarkVerifyUncached` and
     `BenchmarkSignatureOnly` there, to check the < 50 µs cold-verify
     target (GAP-001 showed it is the CPU's Ed25519 speed).

### GAP-024: No native mobile SDKs

- **Severity:** Medium
- **PRD:** §11 Phase 3; §7.4 (iOS, Android, Flutter).
- **Status:** Deliberately deferred on 2026-11-10. Mobile apps use the
  REST API with native token mode: tokens come back in the response body,
  and the app stores the refresh token in the Keychain or Keystore.
  Social sign-in for native apps works through the API (GAP-003, closed).
- **Next steps:**
  1. Build Kotlin (Custom Tabs, Keystore) and Flutter packages, which can
     be built and tested on Linux CI.
  2. Swift (ASWebAuthenticationSession, Keychain) needs macOS runners,
     which cost 10x the Linux rate on private repositories.

### GAP-032: Hosted mode bills only a flat Pro subscription

- **Severity:** Low
- **PRD:** not in the PRD; asked for on 2026-11-12 (Clerk/WorkOS-style
  hosting).
- **Status:** Hosted mode ([saas.md](saas.md)) has self-serve sign-up,
  workspaces with members and invitations, production and development
  environments, and plans whose limits are enforced. Workspace owners buy
  Pro through Stripe Checkout and manage it in Stripe's customer portal;
  webhooks move the workspace's plan ([billing.md](billing.md)).
  Enterprise is set by the deployment's operators.
- **Next steps:**
  1. Metered billing for monthly active users above the plan, instead of
     refusing new users at the limit.
  2. Plans (limits and their Stripe prices) defined in configuration
     rather than in code.

### GAP-033: No admin portal for customers' IT admins

- **Severity:** Low
- **PRD:** not in the PRD; WorkOS's Admin Portal.
- **Status:** A workspace's developers configure SSO, SCIM and domains for
  their customers' organizations themselves, in the dashboard or through
  the Admin API.
- **Next steps:** A link a developer can send to a customer's IT admin,
  opening a page limited to that organization's SAML connection, SCIM
  token and verified domains.

### GAP-034: Development environments behave like production

- **Severity:** Low
- **PRD:** not in the PRD; Clerk's development instances.
- **Status:** A development environment is a separate project with a user
  cap and a banner in the dashboard. It has no shortcuts of its own.
- **Next steps:** Shared OAuth credentials for social sign-in in
  development, emails delivered only to workspace members, and relaxed
  origin rules for `localhost`.

### GAP-035: Platform console follow-ups

- **Severity:** Low
- **PRD:** not in the PRD; the operators' console for hosted mode.
- **Status:** The console ([platform-console.md](platform-console.md))
  shows an overview, every workspace with its detail, and account search;
  operators change plans, suspend and delete workspaces. Some edges remain.
- **Next steps:**
  1. A suspension stops sign-ins and refreshes at once, but access tokens
     already issued stay valid until they expire (10 minutes by default)
     for SDKs that verify locally; other nodes see it within 5 seconds.
     Strict-mode SDKs could hear of it through the revocation feed.
  2. Paging beyond 500 workspaces and 50 accounts, and an index for
     email-prefix search across dashboard accounts.
  3. Members of a suspended workspace can neither see the reason nor
     leave it.
  4. An end-to-end test for suspension at the OIDC `authorize` and
     `/oauth2/token` endpoints (the checks are in place).
  5. Deleting a workspace doesn't cancel its Stripe subscription; cancel it
     in Stripe first.

## Closed

### GAP-016: No documentation site

Closed. `website/` is a Docusaurus site: a landing page at `/`, the pages
of `docs/` under `/docs`, both in the dashboard's design, and
the API reference rendered from `api/openapi.yaml` by Redocly (`make docs`
builds it). Links in the docs that point elsewhere in the repo go to
GitHub, and the build fails on any broken link or anchor. The `docs`
workflow builds the site on every change to the docs, the site or the API
spec, and deploys it to GitHub Pages when the repository variable
`DOCS_DEPLOY` is `true`.

The site resolves only packages published at least two weeks ago and
overrides three Docusaurus build dependencies to patched releases. One low
advisory remains (deepmerge, through the SVG loader, with no fix yet); it
touches only the build, not the published pages.

### GAP-028: Milestone 3 follow-ups (hooks, limits, codes, analytics, streaming)

Closed in the Low-gaps work. Hooks can be set per app (`?app_id=` on the
hooks API), and that app then uses its own hook instead of the project's. A
connection error or 5xx is retried once within the timeout, and `pre_token`
answers can be cached per session for `cache_seconds` while the request is
unchanged, so refreshes needn't wait on the hook. Projects can limit
sessions across all their apps (`max_sessions` and `session_limit_policy`
in project settings), on top of any app's limit. `<SignIn codes="email" |
"phone" | "both">` offers one-time codes. SMS can go through Twilio, Vonage
or MessageBird, with an allowlist of calling codes
(`sms.allowed_prefixes`).

Analytics are counted into their own tables as events happen (kept 400
days, apart from the audit log), shown per day in any time zone, for the
project or one app, with weekly retention cohorts. Audit streaming adds
Splunk HEC and Datadog sinks and keyless S3 credentials
(`audit.s3_instance_credentials`: environment, pod, task or instance
roles), and the S3 test now checks SigV4 signatures against SeaweedFS. See
[hooks.md](hooks.md), [operations.md](operations.md#analytics) and
[audit-streaming.md](audit-streaming.md).

### GAP-030: MFA policy follow-ups

Closed in the Low-gaps work. Required enrollment at sign-in can register a
passkey instead of an authenticator app (`/v1/mfa/enrollment/passkey`,
offered by `<SignIn>`). `<OAuthConsent>` lets the user set up two-step
verification in place: confirming an authenticator, or now registering a
passkey, makes the current session two-step verified. Policies apply at
once: turning one on, or granting a role or membership it covers, revokes
the affected unverified sessions (audited as `mfa.policy_enforced`). See
[mfa-policies.md](mfa-policies.md).

### GAP-027: SCIM gaps

Closed in the Low-gaps work. SCIM filters are parsed into a tree: every RFC
7644 operator with `and`, `or`, `not` and parentheses, translated to
parameterized SQL for users and evaluated in memory for groups. Lists sort
(`sortBy`, `sortOrder`). Resources carry `meta.version` and ETags, with
`If-Match` (412 on a stale change) and `If-None-Match` (304).
`/scim/v2/Bulk` runs up to 100 operations through the same handlers, with
`bulkId` references and `failOnErrors`. See [sso.md](sso.md#provisioning-scim-20).

### GAP-026: SAML service provider gaps

Closed in the Low-gaps work. Connections can accept IdP-initiated sign-in
into a named app and redirect URI, with each unsolicited assertion ID
accepted once. Each connection has its own SP key: it decrypts encrypted
assertions, signs AuthnRequests on request (HTTP-Redirect query
signatures), and signs logout responses; its certificate is in the
metadata. IdP-initiated single logout (signed LogoutRequest, HTTP-POST)
ends the person's federated sessions and answers with a signed
LogoutResponse. Edits keep the certificates unless new ones are sent, and
connections show certificate fingerprints. Not done: the HTTP-Redirect
binding for incoming logout requests, and starting logout at the IdP from
an app. See [sso.md](sso.md).

### GAP-025: OIDC provider gaps

Closed in the Low-gaps work. Added: `prompt=none` through the portal
(`login_required`, `consent_required`, `interaction_required`); RP-
initiated logout (`/oauth2/logout`) and back-channel logout tokens for
every way a relying party's session ends; pairwise subject identifiers per
client; RFC 7662 introspection for confidential clients; pushed
authorization requests (RFC 9126); and dynamic registration (RFC 7591) with
an API key as the initial access token. Per-project issuers came with
GAP-022. Deliberately not supported, and stated in discovery: request
objects (JAR) and the `claims` parameter, since PAR and scopes cover them;
RFC 7592 client management (the Admin API does it). See [oidc-
provider.md](oidc-provider.md).

### GAP-031: Hosted pages are not brandable

Closed in the Low-gaps work. Apps carry an `appearance` (logo, colours,
language tag and replacement texts with `{n}` placeholders), published with
the app's public information and applied by the hosted pages before their
first paint; the dashboard edits it per browser app. Projects with their
own issuer can have a custom domain: the issuer becomes that domain,
requests are routed by Host, the domain's origin may call the API, passkeys
accept it, and the hosted pages move there. Og-Auth still ships English
texts only; other languages are supplied as texts. See [hosted-
pages.md](hosted-pages.md#branding).

### GAP-022: Shared issuer and signing keys across projects

Closed in the Low-gaps work, as an opt-in (the user chose this on
2026-11-11; the shared issuer stays the default). A project with
`own_issuer` signs as `{public_url}/p/{slug}` with its own key ring
(`signing_keys.project_id`), rotated on schedule and published at its own
JWKS. The whole API is served again under that prefix, scoped to the
project. The server checks that a ring's key only vouches for its own
issuer and project. Switching keeps already-issued tokens valid until they
expire. See [projects.md](projects.md#a-projects-own-issuer).

### GAP-021: Settings are per deployment, not per project

Closed in the Low-gaps work. `projects.settings` holds a validated,
explicit list of overrides: sender address, minimum password length, the
four lifetimes (below an app's own), new-device alerts, social auto-linking
and the passkey relying-party ID. They are edited in the dashboard's
Settings page or through `/v1/admin/project-settings`, which refuses
unknown keys. Rate limits, Argon2 cost, the breach check and trusted
proxies stay deployment-wide on purpose; MFA is per app, role and
organization through MFA policies. See [projects.md](projects.md#project-settings).

### GAP-029: Python SDK gaps

Closed in the Low-gaps work. Strict mode now holds the revocation stream
(server-sent events) and falls back to polling only while it is down.
`AsyncVerifier` (on `httpx.AsyncClient`) and the `AsyncAuthenticated`
FastAPI dependency serve asyncio apps. `tests_live` runs both verifiers and
the admin client against the real server inside the product end-to-end
suite; revocation arrived in a few milliseconds. `release-python.yml`
publishes tags `python-vX.Y.Z` to PyPI with trusted publishing. Not yet
done: the one-time PyPI setup and a first release (the name `og-auth` was
free on 2026-11-11).

### GAP-019: Next.js tested against mocks only

Closed in the Low-gaps work. `examples/nextjs` is a Next.js 16 App Router
app using `@og-auth/nextjs`: `proxy.ts`, `<SignIn>`, a server component
reading the session with `getAuth`, and a `withAuth` route handler. CI
builds it and Playwright drives it: the redirect, sign-in, a fresh server
render, a same-origin post, and a refused cross-site post. The real app
found one trap, now in [nextjs.md](nextjs.md): after sign-in,
`router.replace` can replay the client router's cached signed-out redirect,
so use a full page load.

### GAP-001: Cold token verification is slower than the PRD target

Closed in the Low-gaps work by measurement. Profiling showed over 90% of a
cold verification is the Ed25519 check in Go's standard library; parsing
and claim checks add a few microseconds, so hand-rolled parsing would not
help. `BenchmarkSignatureOnly` now shows the floor next to
`BenchmarkVerifyUncached`, and an allocation test guards the SDK's own
overhead in CI. Whether the reference server meets < 50 µs is part of
GAP-018's reference run.

### GAP-014: Import is JSON only and synchronous

Closed in the Low-gaps work. `POST /v1/admin/user-imports` takes up to
100,000 users as JSON or CSV, checks the file at once, and imports the rows
in a River job that saves progress every 200 rows and resumes after a
crash. `GET /v1/admin/user-imports/{id}` reports progress and the first
1,000 failed rows. Uploaded rows are sealed with the master key until the
job finishes. The dashboard's Users page has an Import dialog. See
[operations.md](operations.md).

### GAP-011: Email goes through SMTP only

Closed in the Low-gaps work. `email.provider` picks SMTP or the HTTP API of
SES (v2, SigV4-signed by a small signer checked against the AWS example and
minio-go's), SendGrid, Resend or Postmark. Each sender is tested against a
fake endpoint, and errors name only the provider and HTTP status. Not done:
keyless SES credentials (instance or pod IAM roles); use an access key or
temporary credentials.

### GAP-012: Impersonation has no dashboard button

Closed in the Low-gaps work. The user page has "Start support session" for
operators with `users:impersonate`: it asks for an app, a reason and a
duration. Browser apps open through a one-time link (`/v1/support/handoff`,
two minutes), meant for a private window so the operator's dashboard cookie
on the same host isn't replaced. Other apps get the tokens. "End session
now" revokes it. See [operations.md](operations.md).

### GAP-013: Fastify middleware untested

Closed in the Low-gaps work. A real Fastify 5 app, driven through
`inject()`, checks `fastifyAuth`: missing and bad tokens, claims on the
request, and a refused role check that never reaches the handler. Fastify
is a dev dependency only.

### GAP-023: Project-ID column defaults still in place

Closed in the Low-gaps work. Migration 00026 drops every project_id column
default, so a query that forgets its project now fails instead of writing
into the default project. `internal/db/tenancy_test.go` still checks every
INSERT.

### GAP-017: No multi-arch images and no Terraform example

Closed in the Medium-gaps work, milestone 4. Version tags publish signed
(cosign, keyless), multi-arch (amd64, arm64) images to GHCR with an SBOM
and provenance. The Dockerfile cross-compiles, and CI builds both
architectures on every push. `deploy/terraform/aws` (VPC, EKS, RDS,
ElastiCache, Helm) is checked with `terraform validate` in CI. Not yet
done: a first tagged release, and an apply against a real AWS account.

### GAP-007: No hosted sign-in pages

Closed in the Medium-gaps work, milestone 4. Open question 5 was answered
with a prebuilt bundle of the React components, embedded in the binary and
served at `/hosted/`. A project turns them on as its OIDC portal, so any app
signs people in with a standard OIDC library. See
[hosted-pages.md](hosted-pages.md). Branding is GAP-031.

### GAP-020: Operators cannot be limited to one project

Closed in the Medium-gaps work, milestone 3. Operators can be limited to a
list of projects; inside them their role applies, and they lose
deployment-level powers. The limit is a flag, so deleting their projects
never widens their access. Roles are still deployment-wide: an operator
can't be an admin in one project and a viewer in another.

### GAP-005: Passkeys not tested in a real browser

Closed in the Medium-gaps work, milestone 3. `dashboard/e2e/passkey.e2e.ts`
drives Chromium's virtual authenticator against the example app: it
registers a passkey from `<UserProfile>`, signs out, and signs back in with
the passkey alone, reaching an MFA-only API route. Browser tests now use
`localhost`, because WebAuthn refuses IP addresses as relying-party IDs.
Safari and Firefox are not covered.

### GAP-002: No approximate location on sessions

Closed in the Medium-gaps work, milestone 3. `geo.database_path` points at a
local MaxMind City database. Sessions store `{city, country}`, shown as
`location`, and `geo.ip_retention` clears IPs and locations from sessions
unused for that long. The database is read once at startup; updating it
needs a restart.

### GAP-015: No OpenTelemetry traces

Closed in the Medium-gaps work, milestone 3. OTLP/HTTP export when
`otel.endpoint` is set, with spans for HTTP routes, SQL (`otelpgx`), Redis
(`redisotel`) and River jobs (`otelriver`). A test with a fake collector
checks that passwords, tokens and Authorization headers never appear in
what is exported. See [configuration.md](configuration.md#tracing-opentelemetry).
Logs are not yet correlated with trace IDs.

### GAP-008: No generic OIDC, Microsoft or Apple sign-in

Closed in the Medium-gaps work, milestone 2. Generic OpenID Connect
providers (by issuer and slug), and Microsoft and Apple presets. Microsoft
checks each token's issuer against its tenant, and trusts addresses only
with `xms_edov` or from personal accounts. Apple signs a fresh ES256 client
secret per exchange and takes the form_post callback. See
[social-sign-in.md](social-sign-in.md). Apple and Microsoft are tested
against fakes of their protocols, not the real services.

### GAP-003: Social sign-in is browser-only

Closed in the Medium-gaps work, milestone 2. Native apps send their own PKCE
challenge, get a single-use code at their redirect URI, and redeem it with
the verifier at `POST /v1/oauth/token` for tokens in the body. Linking a
provider to an existing account and SAML sign-in are still browser-only.

### GAP-009: No client credentials grant

Closed in the Medium-gaps work, milestone 1. Machine apps (type `m2m`)
have a client secret, an audience and allowed scopes, and use
`grant_type=client_credentials` at `/oauth2/token`. Tokens have no `sid`,
and the Go, Node and Python verifiers accept them only with an explicit
opt-in. The Go SDK has a caching `ClientCredentials` token source. See
[machine-to-machine.md](machine-to-machine.md). Not done: one audience per
app (no RFC 8707 `resource` parameter), no revocation of individual machine
tokens, and no `private_key_jwt` client authentication.

### GAP-006: No MFA enforcement policies

Closed in the Medium-gaps work, milestone 1. `mfa_policy` on apps and
`requires_mfa` on roles and organizations. A user caught by a policy with no
second factor gets an enrollment challenge instead of tokens. Sessions that
are not two-step verified end at their next refresh. The policy of a relying
party is checked at consent. See [mfa-policies.md](mfa-policies.md);
leftovers are in GAP-030.

### GAP-010: No custom claims hook

Closed by the `pre_token` hook (EVT-5, SES-9) in Phase 3, milestone 3.
Claims are namespaced only in that reserved names are refused. See
[hooks.md](hooks.md).

