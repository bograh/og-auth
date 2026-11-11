# Performance

## Load tests

`load/` holds k6 scenarios for the PRD's §9.1 targets, and a runner that
starts a local stack and seeds it:

```sh
make build
load/run-local.sh                       # jwks, refresh, signin (production argon2)
ARGON2=cheap load/run-local.sh signin   # sign-in without argon2's cost
```

| Scenario | What it measures |
|---|---|
| `jwks.js` | `GET /.well-known/jwks.json`, the endpoint SDKs fetch keys from |
| `refresh.js` | Token refresh with rotation. Users sign in during setup; each virtual user then rotates its own session. |
| `signin.js` | Password sign-in across 5,000 accounts, to stay under the per-account limit of 5 a minute |

The runner pins the server to four CPUs (`SERVER_CPUS`, the PRD's "4 vCPU
node"). Requests arrive through 127.0.0.1, a trusted proxy, with spread
`X-Forwarded-For` addresses, so per-IP rate limits stay out of the numbers.
Users are seeded in SQL from one API-created template, which takes a
second. A full run takes about six minutes.

## Results so far: a laptop, not a reference deployment

These numbers come from an Intel i7-10510U (4 cores, 8 threads) with 16
GiB of RAM, under WSL2. The server ran on 4 of the 8 threads. PostgreSQL
17 (data on tmpfs), Redis 7 and k6 shared the other 4, so every component
competed for CPU. **They do not confirm or rule out the PRD targets.**

| Scenario | Load asked | Achieved | Latency | Errors | PRD target |
|---|---|---|---|---|---|
| JWKS | 3,000/s | 2,940/s | (CPU-bound on k6) | 0% | none |
| Refresh | 2,000/s | 260–430/s | p50 0.8 s, p99 1.3–2.2 s | 0% | ≥ 2,000/s, p99 < 30 ms |
| Sign-in, production argon2 | 8/s | 7.7/s | p50 0.83 s, p99 2.6 s | 0% | none for the hash itself |
| Sign-in, cheap argon2 | 200/s | 152/s | p50 1.8 s, p99 2.8 s | 0.7% | p99 < 100 ms excluding argon2 |

What the profiles showed:

- **The server isn't the bottleneck here.** During refresh it used about
  2.2 of its 4 CPUs. Requests queued for database connections, while the
  40 PostgreSQL backends together used about 3.6 cores on the 4 threads
  they shared with k6 and Redis.
- **Each refresh makes about ten database round trips.** Simple
  primary-key statements took 0.3–2 ms here because of CPU contention.
  Caching the app, the hook configuration and the revocation epoch, and
  folding the MFA-policy check into another query, would remove about four
  of them (GAP-018).
- **Production argon2 (64 MiB, 3 passes, 2 lanes)** allows about 8
  sign-ins a second on 4 laptop CPUs. That is the cost of resisting
  offline cracking. Size API nodes for your sign-in peak, or lower the cost
  within OWASP's guidance.
- **Docker networking matters:** Docker's userland port proxy cost more
  CPU than Og-Auth itself, so the runner uses host networking. A Docker
  volume on WSL2 took hundreds of milliseconds per commit, so PostgreSQL
  keeps its data on tmpfs by default (`PG_TMPFS=0` to compare).

## Found by load testing

The first runs found a deadlock. Token issuance ran in a transaction but
read the pre_token hook and the signing key through the connection pool.
Under load every connection waited for a second one, and sign-in and
refresh stopped. It's fixed, and a regression test now issues tokens
concurrently through a two-connection pool.

## Micro-benchmarks

Token verification in the Go SDK is covered by `go test -bench` in
`sdks/go`. A new token costs the Ed25519 check (`BenchmarkSignatureOnly`,
70–110 µs on the laptop above) plus a few microseconds; see
[sdk-go.md](sdk-go.md#performance).
