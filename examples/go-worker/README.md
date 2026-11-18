# Go worker: machine-to-machine tokens

A background job that calls the Acme Tasks API **as itself**, with no user
involved. It gets an access token through the OAuth 2.0 client credentials
grant and reads `GET /internal/summary`, which accepts only machine tokens
with the `tasks:report` scope (see [the contract](../tasks-api.md)).

```text
$ go run . -every 30s
time=… level=INFO msg="fetched a machine token" endpoint=/oauth2/token status=200
Tasks summary at 2026-11-18T19:02:11Z
  ORGANIZATION                          TOTAL  DONE  OPEN
  019a7c1e-…                            4      1     3
Tasks summary at 2026-11-18T19:02:41Z
  …
```

The token request is logged once: `ogauth.ClientCredentials` caches the
token and asks for a new one only when it is close to expiry.

## What it shows

| SDK feature | Where |
|---|---|
| `ogauth.ClientCredentials`: fetches, caches and renews machine tokens | [`main.go`](main.go) `newWorker` |
| Asking for only the scopes a job needs (`Scopes`) | `newWorker` |
| A custom `HTTPClient` for the token endpoint (here, to log requests) | `logTokenRequests` |
| Problem responses from an API protected by the Node or Python SDK | `report` |

The receiving side is in the Node and Python demos: a second verifier with
`acceptMachineTokens` / `accept_machine_tokens`, the machine audience, and a
`tasks:report` scope check.

## Run it

1. Start Og-Auth and run `examples/setup.mjs` (see [the examples
   README](../README.md)). It creates the machine app *Acme Tasks report
   worker* with the audience `https://tasks-api.local` and the allowed scope
   `tasks:report`, and writes its ID and secret to `examples/.env.demo`.
2. Start one of the Tasks APIs (`node-express` on 8091 or `python-fastapi`
   on 8092).
3. Run the worker:

```sh
cd examples/go-worker
set -a; . ../.env.demo; set +a
go run .                                        # once, against the Node API
TASKS_API_URL=http://localhost:8092 go run . -every 30s   # repeatedly, against Python
```

| Variable | Default |
|---|---|
| `OGAUTH_ISSUER` | `http://localhost:8080` |
| `OGAUTH_M2M_CLIENT_ID`, `OGAUTH_M2M_CLIENT_SECRET` | required |
| `TASKS_API_URL` | `http://localhost:8091` |

`go test ./...` runs the worker against a fake token endpoint and API, and
checks the token is fetched once across several reports.
