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
  4. Run the Go SDK's `BenchmarkVerifyUncached` and
     `BenchmarkSignatureOnly` there, to check the < 50 µs cold-verify
     target (GAP-001 showed it is the CPU's Ed25519 speed).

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

