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

## Closed

_None yet._
