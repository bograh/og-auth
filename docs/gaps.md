# Known gaps

Things that fall short of [PRD.md](../PRD.md), or that we chose to defer,
with enough context to pick them up later. Each gap has a stable ID; when
one is closed, move it to [Closed](#closed) with the commit that fixed it.

Severity:

- **High:** a PRD requirement or security property is not met.
- **Medium:** a promised feature is missing or partial.
- **Low:** polish, or a performance target missed by a small margin.

## Open

### GAP-001: Cold token verification is slower than the PRD target

- **Severity:** Low
- **PRD:** §9.1, local token verification in the Go SDK under 50 µs p99.
- **Status:** A token the verifier has not seen before takes about 100 µs
  on a development laptop (WSL2): an Ed25519 check plus JSON parsing. A
  repeat token takes about 3 µs, because the signature result is cached.
- **Next steps:** Benchmark on the reference 4-vCPU server before
  optimising. Candidates are hand-rolled claim parsing instead of
  `encoding/json`, and fewer allocations. Add a CI benchmark guard once
  the numbers are stable.

### GAP-004: External penetration test not done

- **Severity:** High (a release requirement, not a code gap)
- **PRD:** SEC-16 (third-party penetration test before v1.0 GA); Phase 2
  plan.
- **Status:** Only internal testing so far: automated security tests in the
  suites, and fuzzing of token parsing and decryption.
- **Next steps:** Engage an external tester against a staging deployment
  built from the v1.0 release candidate. Fix and retest findings before GA.

### GAP-011: Email goes through SMTP only

- **Severity:** Low
- **PRD:** NTF-1 (SES, SendGrid, Resend, Postmark at P1).
- **Status:** All of these providers offer SMTP, which works today, but
  their HTTP APIs are not supported.
- **Next steps:** Add a `mail.Sender` implementation for each HTTP API,
  selected by `email.provider`.

### GAP-012: Impersonation has no dashboard button

- **Severity:** Low
- **PRD:** ADM / DASH (support tooling).
- **Status:** `POST /v1/admin/users/{id}/impersonate` works and is audited,
  but only through the API.
- **Next steps:** Add a "Start support session" action on the user page,
  gated on the `users:impersonate` scope. It should ask for a reason and a
  duration, then open the target app with the issued session.

### GAP-013: Fastify middleware untested

- **Severity:** Low
- **PRD:** SDK-NODE.
- **Status:** `fastifyAuth` shares its core with the tested Express and Hono
  middleware, but has no test of its own.
- **Next steps:** Add a test using `fastify.inject()`. Fastify would be a
  dev dependency only.

### GAP-014: Import is JSON only and synchronous

- **Severity:** Low
- **PRD:** ADM bulk import (CSV/JSON).
- **Status:** `POST /v1/admin/users/import` takes up to 1,000 users as JSON
  and finishes inside the request. There is no CSV import, and no progress
  tracking for larger migrations.
- **Next steps:** Accept CSV, and run large imports as a River job with a
  status endpoint and a per-row error report.

### GAP-016: No documentation site

- **Severity:** Low
- **PRD:** §5 (Docusaurus or Mintlify-style site).
- **Status:** The documentation is Markdown in `docs/`, readable on GitHub.
  The API reference is the OpenAPI file.
- **Next steps:** Build a Docusaurus site from `docs/`, with the API
  reference rendered from `api/openapi.yaml`, and deploy it from CI.

### GAP-018: Performance targets not confirmed

- **Severity:** Medium
- **PRD:** §9.1.
- **Status:** k6 scenarios and a local runner exist (`load/`). The first
  laptop results are in [performance.md](performance.md); they found and
  fixed a pool deadlock. Refresh reached 260–430/s with p99 above 1 s, on
  a machine where the server shared CPU with PostgreSQL, Redis and k6. That
  says little about the 2,000/s, 30 ms target either way.
- **Next steps:**
  1. Run the suite against a reference deployment (4 vCPU API node, managed
     PostgreSQL and Redis, k6 on separate machines), and record the
     results.
  2. Cut database round trips per refresh, which are about ten today.
     Cache the app, the hook configuration and the revocation epoch for a
     few seconds, and fold the MFA-policy check into another query.
  3. Measure admin user search with 1M users (needs a bulk seed like the
     runner's).

### GAP-019: Next.js tested against mocks only

- **Severity:** Low
- **PRD:** SDK-NEXT.
- **Status:** `@og-auth/nextjs` unit tests mock `next/headers`. No real
  Next.js app is built or run in CI.
- **Next steps:** Add `examples/nextjs`. Then add a CI job that builds it
  and runs Playwright through sign-in, a protected server component, the
  middleware redirect, and a cross-origin POST refused by `withAuth`.

### GAP-021: Settings are per deployment, not per project

- **Severity:** Low
- **PRD:** §11 Phase 3 (multi-project tenancy).
- **Status:** These are set in the configuration file and apply to every
  project:
  - password policy;
  - rate limits;
  - session lifetimes;
  - MFA settings;
  - the email sender address and provider;
  - WebAuthn relying-party ID.

  Apps already carry their own branding and token lifetimes, and email
  templates are per project.
- **Next steps:** Add a `projects.settings` JSON column, overlaid on the
  file configuration for the fields that make sense per project (sender
  address, password policy, lifetimes). Each overridable field should be
  explicitly listed and validated.

### GAP-022: Shared issuer and signing keys across projects

- **Severity:** Low (a design choice, recorded for review)
- **PRD:** §11 Phase 3 (multi-project tenancy).
- **Status:** All projects share one issuer URL, one JWKS and the same
  signing keys. Tokens are kept apart by `aud` (each app belongs to one
  project), and they also carry `pid`. As a consequence, revoking or
  rotating a key affects every project. Some customers may also want a
  per-tenant issuer for compliance.
- **Next steps:** If needed, add per-project issuers
  (`/p/{slug}/.well-known/...`) with their own key rings. This matters for
  the OIDC provider mode (milestone 2), whose discovery document names one
  issuer.

### GAP-023: Project-ID column defaults still in place

- **Severity:** Low (planned follow-up)
- **PRD:** §9.3.4 (expand/contract migrations).
- **Status:** Migration 00012 gave every `project_id` column a default of
  the default project, so pods of the previous release keep working
  during a rolling upgrade. Current code always sets the column, and
  `internal/db/tenancy_test.go` checks every INSERT. The defaults could
  still hide a mistake in a query written outside sqlc.
- **Next steps:** In the release after the one that ships 00012, add a
  migration that drops the defaults.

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

### GAP-025: OIDC provider gaps

- **Severity:** Low
- **PRD:** AUTH-13.
- **Status:** The core profile is done: code plus PKCE, discovery, JWKS,
  userinfo and revocation. The following are not supported:
  - **`prompt=none` (silent sign-in).** It returns `login_required`. The
    provider keeps no browser session of its own, because the portal holds
    it.
  - **Logout.** There is no RP-initiated, front-channel or back-channel
    logout. Relying parties can revoke their own tokens, and users can
    disconnect an app.
  - **Pairwise subject identifiers.** `sub` is the user ID, the same for
    every relying party.
  - **Advanced requests.** Dynamic client registration, request objects
    (JAR), pushed authorization requests (PAR) and the `claims`
    parameter.
  - **Token introspection for relying parties.** Admin API introspection
    works, but it isn't an RFC 7662 endpoint for relying parties.
  - **Per-project issuers.** See GAP-022.
- **Next steps:**
  1. Silent sign-in: have the portal answer a hidden-iframe or
     top-level `prompt=none` round trip from its own session.
  2. Add `end_session_endpoint`, and back-channel logout tokens sent
     through the webhook delivery client.
  3. Offer pairwise `sub` as a per-client setting.

### GAP-026: SAML service provider gaps

- **Severity:** Low
- **PRD:** AUTH-14.
- **Status:** SP-initiated sign-in with signed assertions, SSO
  enforcement, group-to-role mapping and profile updates are done (see
  [sso.md](sso.md)). Not supported:
  - **IdP-initiated sign-in.** It's refused on purpose (no
    `InResponseTo`), but some customers launch apps from IdP dashboards.
  - **Single logout (SLO).**
  - **Signed AuthnRequests and encrypted assertions.**
  - **Editing a connection keeps the certificate.** The dashboard can't
    show the current certificate, so editing means pasting it again (the
    API needs it on every PUT).
- **Next steps:**
  1. Offer optional IdP-initiated sign-in behind a per-connection switch,
     with a short assertion-ID replay cache.
  2. Add SP signing keys for signed requests and encrypted assertions.
  3. Return certificate fingerprints, and accept PUT without certificates
     to keep the current ones.

### GAP-027: SCIM gaps

- **Severity:** Low
- **PRD:** §11 Phase 3 (SCIM).
- **Status:** Users and Groups, with the filters IdPs use, are done.
  Groups drive roles through the connection's group mappings. Not
  supported: bulk operations, ETags, sorting, and filters beyond `eq` on
  the attributes listed in [sso.md](sso.md).
- **Next steps:** Add ETags (`meta.version`) if an IdP needs them; none of
  Okta, Entra ID or OneLogin requires them.

### GAP-028: Milestone 3 follow-ups (hooks, limits, codes, analytics, streaming)

- **Severity:** Low
- **PRD:** EVT-5, SES-10, AUTH-5, DASH-10, AUD-4.
- **Status:**
  - **Hooks** are per project, not per app. Calls are not retried within
    their timeout. `pre_token` runs on every refresh, adding its latency
    there.
  - **Session limits** are per app only, with no per-project (all apps)
    limit.
  - **Sign-in codes** have no `<SignIn>` UI yet, only client methods.
    Twilio is the only SMS provider, and there's no per-country
    allowlist for SMS.
  - **Analytics** use UTC days only and come from the audit log, so they
    follow its retention. There are no cohort or retention charts, and no
    breakdown by app.
  - **Audit streaming** supports HTTP and S3 only. There are no built-in
    Splunk HEC or Datadog formats and no IAM-role (keyless) S3
    authentication. The S3 test uses S3Mock, which doesn't check request
    signatures (MinIO images are no longer public).
- **Next steps:**
  1. Add a `codes` option to `<SignIn>`.
  2. Add an SMS country allowlist and Vonage and MessageBird senders.
  3. Add Splunk HEC and Datadog formats for streaming.
  4. Add per-app hook overrides.
  5. Add an S3 signature test against a server that checks SigV4
     (SeaweedFS with identities).

### GAP-029: Python SDK gaps

- **Severity:** Low
- **PRD:** §7.4 (Python SDK).
- **Status:**
  - **Strict mode polls.** It checks the revocation snapshot every 2
    seconds rather than holding the server-sent-events stream the Go and
    Node SDKs use.
  - **Synchronous only.** There's no `asyncio` verifier or admin client.
    FastAPI runs the dependency in its threadpool.
  - **No server test.** Tests run against `FakeIssuer`, which mirrors the
    server's token format; nothing runs the SDK against a real Og-Auth
    server.
  - **Not on PyPI.** The package isn't published yet.
- **Next steps:**
  1. Add an end-to-end test in CI that runs the server binary and the
     SDK against it.
  2. Add an async variant built on `httpx.AsyncClient`, with streaming
     revocations.
  3. Set up a release workflow that publishes to PyPI with trusted
     publishing.

### GAP-030: MFA policy follow-ups

- **Severity:** Low
- **PRD:** AUTH-11.
- **Status:** Policies per app, role and organization work (see
  [mfa-policies.md](mfa-policies.md)). The following are missing:
  - **Enrollment uses an authenticator app only.** Users who must enroll
    during sign-in can't choose a passkey at that step. They can add one
    afterwards.
  - **No inline enrollment for relying parties.** When a relying party's
    policy applies and the portal session isn't two-step verified, the
    consent screen asks the user to turn it on in their account settings,
    then try again.
  - **Changes apply at the next refresh, not at once.** Access tokens that
    were already issued stay valid for their lifetime.
- **Next steps:** Offer passkey registration with the enrollment token,
  and embed `<MfaEnrollment>` in `<OAuthConsent>` (that needs a
  session-bound enrollment endpoint).

### GAP-031: Hosted pages are not brandable

- **Severity:** Low
- **PRD:** UI-3.
- **Status:** The hosted pages (GAP-007, closed) show the project's name and
  follow the browser's light or dark theme. There's no logo, colour, custom
  domain per project, or translation choice.
- **Next steps:** Store an `appearance` object on the hosted app (logo URL,
  primary colour, locale) and pass it to `<OgAuthProvider>`. Custom domains
  need per-project issuers (GAP-022).

## Closed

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

