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

### GAP-002: No approximate location on sessions

- **Severity:** Medium
- **PRD:** SES-1 ("approximate geo"), §9.5.2 (local MaxMind GeoLite2
  database, no third-party calls).
- **Status:** The `sessions.geo` column exists but is never filled. The
  session list shows the device and IP address only.
- **Next steps:** Add `geo.database_path` config pointing at a GeoLite2-City
  `.mmdb` file, look the IP up at session creation, and store
  `{city, country}`. Retention of IP and location must be configurable
  (§9.5.2). The licence forbids bundling the database, so operators
  download it themselves.

### GAP-003: Social sign-in is browser-only

- **Severity:** Medium
- **PRD:** AUTH-6 and SES-6 (tokens in the body for mobile and CLI clients).
- **Status:** `/v1/oauth/{provider}/authorize` refuses `native` apps. After
  the callback, the session is handed over as the browser refresh cookie,
  which native apps cannot use.
- **Next steps:** For native apps, redirect back with a one-time,
  short-lived code instead of setting the cookie. Add a token endpoint
  where the app exchanges that code, plus its own PKCE verifier, for
  tokens in the response body (the RFC 8252 pattern).

### GAP-004: External penetration test not done

- **Severity:** High (a release requirement, not a code gap)
- **PRD:** SEC-16 (third-party penetration test before v1.0 GA); Phase 2
  plan.
- **Status:** Only internal testing so far: automated security tests in the
  suites, and fuzzing of token parsing and decryption.
- **Next steps:** Engage an external tester against a staging deployment
  built from the v1.0 release candidate. Fix and retest findings before GA.

### GAP-005: Passkeys not tested in a real browser

- **Severity:** Medium
- **PRD:** AUTH-4, SDK-JS-4.
- **Status:** The server ceremony is tested end to end with a software
  authenticator written in Go (registration, sign-in, second factor,
  replay, clone detection, wrong origin). The browser half is covered by
  unit tests of the encoding helpers only. No test runs
  `navigator.credentials` in a browser.
- **Next steps:** Add a Playwright test using Chromium's virtual
  authenticator (CDP `WebAuthn.addVirtualAuthenticator`) against the
  example app: register, sign out, sign in with the passkey.

### GAP-007: No hosted sign-in pages

- **Severity:** Medium
- **PRD:** UI-3; open question 5.
- **Status:** Non-React apps have to build their own forms against the API.
- **Next steps:** Decide open question 5 first (server-rendered templates
  or a prebuilt bundle of the React components). Then serve `/login`,
  `/signup` and `/reset`, using the app's branding and a redirect-URI
  allowlist.

### GAP-008: No generic OIDC, Microsoft or Apple sign-in

- **Severity:** Medium
- **PRD:** AUTH-7, AUTH-6.
- **Status:** Only Google and GitHub are built in.
- **Next steps:** Add an OIDC provider type configured by discovery URL,
  validating the ID token (issuer, audience, nonce, signature through the
  provider's JWKS). Microsoft and Apple then become presets. Apple also
  needs a client secret signed as a JWT, and its name is only sent on the
  first sign-in.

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

### GAP-015: No OpenTelemetry traces

- **Severity:** Medium
- **PRD:** §5 (observability), §9.4.2.
- **Status:** Structured logs and Prometheus metrics exist, but there are
  no traces.
- **Next steps:** Use otelhttp in the router, the pgx tracer and the
  go-redis OTel hook, with spans around River jobs. Export over OTLP when
  `otel.endpoint` is set. Spans must never carry tokens, cookies or
  request bodies.

### GAP-016: No documentation site

- **Severity:** Low
- **PRD:** §5 (Docusaurus or Mintlify-style site).
- **Status:** The documentation is Markdown in `docs/`, readable on GitHub.
  The API reference is the OpenAPI file.
- **Next steps:** Build a Docusaurus site from `docs/`, with the API
  reference rendered from `api/openapi.yaml`, and deploy it from CI.

### GAP-017: No multi-arch images and no Terraform example

- **Severity:** Medium
- **PRD:** §10.3 deliverables.
- **Status:** CI builds an amd64 image but publishes nothing. There is no
  Terraform example for AWS.
- **Next steps:** Add a release workflow (on tags) that publishes signed,
  multi-arch (amd64/arm64) images with an SBOM. Add
  `deploy/terraform/aws` (RDS, ElastiCache, EKS plus the Helm chart).

### GAP-018: Performance targets not measured

- **Severity:** Medium
- **PRD:** §9.1.
- **Status:** No load test has been run. Only micro-benchmarks exist (see
  GAP-001).
- **Next steps:** Write k6 scenarios for sign-in, refresh and JWKS. Run
  them against the reference deployment and record the results in the
  docs. Password hashing will dominate sign-in, so report it separately.

### GAP-019: Next.js tested against mocks only

- **Severity:** Low
- **PRD:** SDK-NEXT.
- **Status:** `@og-auth/nextjs` unit tests mock `next/headers`. No real
  Next.js app is built or run in CI.
- **Next steps:** Add `examples/nextjs`. Then add a CI job that builds it
  and runs Playwright through sign-in, a protected server component, the
  middleware redirect, and a cross-origin POST refused by `withAuth`.

### GAP-020: Operators cannot be limited to one project

- **Severity:** Medium
- **PRD:** §11 Phase 3 (multi-project tenancy), DASH-11.
- **Status:** Operators belong to the deployment and can work in every
  project. Only API keys can be confined to one project, so an agency
  cannot give a customer dashboard access to just that customer's
  project.
- **Next steps:** Add `project_operators (project_id, user_id, role)`.
  `AuthenticateAdmin` would then return the projects an operator may
  enter, and `ScopeAdmin` would refuse the others. In the dashboard, the
  switcher would list only those projects.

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
  Social sign-in for native apps also needs GAP-003.
- **Next steps:**
  1. Fix GAP-003 first.
  2. Build Kotlin (Custom Tabs, Keystore) and Flutter packages, which can
     be built and tested on Linux CI.
  3. Swift (ASWebAuthenticationSession, Keychain) needs macOS runners,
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

- **Severity:** Medium
- **PRD:** AUTH-14.
- **Status:** SP-initiated sign-in with signed assertions is done. Not
  supported:
  - **IdP-initiated sign-in.** It's refused on purpose (no
    `InResponseTo`), but some customers use IdP dashboards to launch
    apps.
  - **Single logout (SLO).**
  - **Signed AuthnRequests and encrypted assertions.**
  - **SSO enforcement.** A domain with a connection can still use
    passwords and magic links.
  - **Profile updates.** Attributes only set the name when the account is
    created.
  - **Group mapping.** There's no mapping from IdP groups to roles.
- **Next steps:**
  1. Add `enforce` on connections: refuse password, magic-link and social
     sign-in for their domains.
  2. Map a groups attribute to roles.
  3. Offer optional IdP-initiated sign-in behind a per-connection switch,
     with a short assertion-ID replay cache.
  4. Add SP signing keys for signed requests and encrypted assertions.

### GAP-027: SCIM gaps

- **Severity:** Medium
- **PRD:** §11 Phase 3 (SCIM).
- **Status:** User provisioning is done. Not supported:
  - **The Groups resource,** so IdP group pushes can't map to
    organizations or roles.
  - **Other filters.** Only `userName eq "..."` works; `externalId eq`
    and `emails` filters don't.
  - **Bulk operations, ETags and sorting.**
- **Next steps:** Add `/Groups`, mapped to roles in the connection's
  organization, with membership changes through PATCH. That should be
  designed with the SAML group-to-role mapping from GAP-026.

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

## Closed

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

