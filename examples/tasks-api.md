# The Acme Tasks API

The demos share one small product, **Acme Tasks**: a to-do list per
organization. The same HTTP API is built twice, once with each server SDK,
so the React app and the Go worker work against either:

| Demo | SDK | Default address |
|---|---|---|
| [`node-express`](node-express) | `@og-auth/node` | `http://localhost:8091` |
| [`python-fastapi`](python-fastapi) | `ogauth` (Python) | `http://localhost:8092` |

This page is the contract both follow.

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `OGAUTH_ISSUER` | yes | The Og-Auth server, e.g. `http://localhost:8080` |
| `OGAUTH_APP_ID` | yes | The Acme Tasks app's ID: the `aud` of user tokens |
| `OGAUTH_API_KEY` | no | An Admin API key with `revocations:read` and `sessions:write`. Turns on strict verification (revoked sessions rejected within seconds) and `POST /api/sessions/revoke-all` |
| `OGAUTH_WEBHOOK_SECRET` | no | The webhook endpoint's signing secret. Turns on `POST /webhooks/ogauth` |
| `OGAUTH_M2M_AUDIENCE` | no | The audience of machine tokens for `/internal/*`. Default `https://tasks-api.local` |
| `PORT` | no | Default 8091 (Node) or 8092 (Python) |
| `HOST` | no | The interface to listen on. Default `127.0.0.1`; `setup.mjs` sets `0.0.0.0` so Og-Auth in Docker can deliver webhooks |
| `WEB_ORIGIN` | no | The React app's origin, allowed by CORS. Default `http://localhost:5173` |

## Roles and permissions

Tasks belong to the caller's **active organization** (the `org_id` claim).
`examples/setup.mjs` creates these roles:

| Role | Permissions |
|---|---|
| `tasks:admin` | `tasks:read`, `tasks:write`, `tasks:delete`, `tasks:export` |
| `tasks:member` | `tasks:read`, `tasks:write` |

A caller in personal mode (no `org_id`) has none of them, so every
`/api/tasks` route answers 403 `insufficient_permission` until they pick an
organization.

## Errors

Every error is `application/problem+json` with at least
`{ "status", "code", "detail" }`. The SDKs' middleware produce the
authentication ones; the API uses the same shape for its own:

| Status | `code` | When |
|---|---|---|
| 401 | `unauthenticated`, `invalid_token` | No token, or a bad, expired or revoked one |
| 403 | `insufficient_permission` | The token lacks the route's permission |
| 403 | `mfa_required` | The session didn't use two-step verification |
| 403 | `reauthentication_required` | The user last authenticated more than 5 minutes ago |
| 403 | `insufficient_scope` | A machine token lacks the scope |
| 400 | `invalid_request` | A malformed body |
| 404 | `not_found` | No such task in this organization |
| 400 | `invalid_signature` | A webhook whose signature doesn't verify |
| 502 | `upstream_error` | The Admin API call behind revoke-all failed |
| 503 | `auth_unavailable` | Strict mode lost the revocation feed (the SDK answers this) |
| 503 | `not_configured` | The feature needs a variable that isn't set |

## Routes

A task is `{ "id", "title", "done", "created_by", "created_at" }`. Tasks are
kept in memory. Times the API generates (`created_at`, `exported_at`,
`generated_at`, `auth_time`, `expires_at`) are Unix seconds; an activity
event's `created_at` is passed on as Og-Auth sent it (RFC 3339).

| Route | Needs | Answer |
|---|---|---|
| `GET /healthz` | nothing | 204 |
| `GET /api/me` | a user token | `{ user_id, session_id, org_id, roles, permissions, mfa, auth_time, expires_at }` (`org_id` is `null` in personal mode; times are Unix seconds) |
| `GET /api/tasks` | `tasks:read` | `{ "tasks": [...] }`, oldest first |
| `POST /api/tasks` `{ "title" }` | `tasks:write` | 201 and the task. `title` is 1–200 characters after trimming |
| `PATCH /api/tasks/{id}` `{ "done" }` | `tasks:write` | The task |
| `DELETE /api/tasks/{id}` | `tasks:delete` | 204 |
| `POST /api/tasks/export` | `tasks:export`, two-step verification, and authentication within 5 minutes (step-up) | `{ "exported_at", "org_id", "tasks" }` |
| `POST /api/sessions/revoke-all` | a user token, and `OGAUTH_API_KEY` | 204, after revoking every session of the caller through the Admin API |
| `GET /api/activity` | a user token | `{ "events": [{ id, type, created_at }] }`, the 20 latest webhook events, newest first |
| `POST /webhooks/ogauth` | a valid `Og-Auth-Signature`, and `OGAUTH_WEBHOOK_SECRET` | 204; 400 `invalid_signature` otherwise |
| `GET /internal/summary` | a **machine** token with scope `tasks:report` and audience `OGAUTH_M2M_AUDIENCE` | `{ "generated_at", "organizations": [{ org_id, total, done }] }` |

User tokens are refused on `/internal/*` and machine tokens on `/api/*`,
both with 401 `invalid_token`: each has its own verifier. The machine
verifier also checks the token really is a machine token, because the SDKs'
`acceptMachineTokens` option admits machine tokens *as well as* user ones.

CORS allows `WEB_ORIGIN` with methods `GET, POST, PATCH, DELETE` and headers
`Authorization, Content-Type`, without credentials.
