# Acme Tasks API: Python (FastAPI)

The [Acme Tasks API](../tasks-api.md) built with the Og-Auth Python SDK
(`ogauth`, from [`sdks/python`](../../sdks/python)) and FastAPI. It answers
the same routes, status codes and errors as the Node demo, so the React app
and the Go worker work against either one. It listens on
`http://127.0.0.1:8092`.

## What it shows

| SDK feature | Where |
|---|---|
| `AsyncVerifier.create(...)` in a FastAPI lifespan, closed with `aclose()` | [`app/main.py`](app/main.py) (`lifespan`) |
| Strict verification (revocation stream) when `OGAUTH_API_KEY` is set | `app/main.py` (`strict=...`) |
| A second verifier for machine tokens: `accept_machine_tokens=True`, its own audience | `app/main.py` (`machine_verifier`) |
| `ogauth.fastapi.AsyncAuthenticated(verifier, *checks)` as a dependency | `app/main.py` (`user`, `machine`) |
| `require_permission`, `require_mfa`, `require_recent_auth(300)` (step-up), `require_scope` | `app/main.py` (routes) |
| A custom `Check` (`machine_only`, `in_organization`) next to the SDK's | `app/main.py` |
| `Claims`: `subject`, `org_id`, `permissions`, `has_mfa()`, `is_machine`... | `app/main.py` (`/api/me`) |
| `AdminClient.revoke_all_sessions` (synchronous, run in a thread) | `app/main.py` (`revoke_all`) |
| `verify_webhook` over the raw body | `app/main.py` (`webhook`) |
| The SDK's 401/403 problems turned into `application/problem+json` | [`app/errors.py`](app/errors.py) |
| `ogauth.testing.FakeIssuer`: real signed tokens in tests, no server | [`tests/conftest.py`](tests/conftest.py), [`tests/test_api.py`](tests/test_api.py) |

The rest is plain app code: [`app/settings.py`](app/settings.py) reads the
environment and [`app/store.py`](app/store.py) keeps tasks (per
organization) and the latest webhook events in memory.

Every error is `application/problem+json`. The SDK's own errors also carry
`type` and `title` (RFC 9457) and a `WWW-Authenticate` header on 401s:

```json
{"type": "https://og-auth.dev/problems/unauthenticated", "title": "Unauthorized",
 "status": 401, "code": "unauthenticated", "detail": "Send an access token in the Authorization header."}
```

## Run it

You need [uv](https://docs.astral.sh/uv/) and an Og-Auth server set up by
`examples/setup.mjs`, which writes `examples/.env.demo`.

```sh
cd examples/python-fastapi
uv sync
set -a; . ../.env.demo; set +a
uv run python -m app            # http://127.0.0.1:8092
```

Or with uvicorn's reloader:

```sh
uv run uvicorn --factory app.main:create_app_from_env --host 127.0.0.1 --port 8092 --reload
```

| Variable | |
|---|---|
| `OGAUTH_ISSUER`, `OGAUTH_APP_ID` | Required |
| `OGAUTH_API_KEY` | Strict verification and `POST /api/sessions/revoke-all`. With it set, the app loads revocations at startup and won't start if the issuer can't be reached |
| `OGAUTH_WEBHOOK_SECRET` | `POST /webhooks/ogauth` |
| `OGAUTH_M2M_AUDIENCE` | Default `https://tasks-api.local` |
| `PORT`, `WEB_ORIGIN` | Default `8092`, `http://localhost:5173` |
| `HOST` | Default `127.0.0.1`. `setup.mjs` sets `0.0.0.0` so Og-Auth in Docker can deliver webhooks |

## Try it

Get a user token by signing in through the React app (or copy one from its
network tab), then:

```sh
TOKEN=eyJ...
API=http://127.0.0.1:8092

curl -i $API/healthz                                              # 204
curl -s $API/api/me -H "Authorization: Bearer $TOKEN"
curl -s $API/api/tasks -H "Authorization: Bearer $TOKEN"          # 403 in personal mode
curl -s $API/api/tasks -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"title":"Ship the demo"}'
curl -s -X PATCH $API/api/tasks/<id> -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"done":true}'
curl -i -X DELETE $API/api/tasks/<id> -H "Authorization: Bearer $TOKEN"    # tasks:delete
curl -s -X POST $API/api/tasks/export -H "Authorization: Bearer $TOKEN"    # MFA + signed in < 5 min
curl -i -X POST $API/api/sessions/revoke-all -H "Authorization: Bearer $TOKEN"
curl -s $API/api/activity -H "Authorization: Bearer $TOKEN"
```

A machine token, for `/internal/summary` (the machine app's ID and secret
come from `setup.mjs`):

```sh
M2M=$(curl -s -u "$OGAUTH_M2M_CLIENT_ID:$OGAUTH_M2M_CLIENT_SECRET" -d grant_type=client_credentials \
  -d scope=tasks:report "$OGAUTH_ISSUER/oauth2/token" | jq -r .access_token)
curl -s $API/internal/summary -H "Authorization: Bearer $M2M"
curl -s $API/api/me -H "Authorization: Bearer $M2M"               # 401: not a user
```

## Develop

```sh
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run mypy app tests
```

The tests mint real EdDSA-signed tokens with `FakeIssuer` and serve its
JWKS to the app through an `httpx` transport (`create_app(settings,
transport=issuer.transport())`), so they need no server.

Dependencies only resolve to releases at least two weeks old
(`exclude-newer` in `pyproject.toml`); move that date on purpose when
upgrading.
