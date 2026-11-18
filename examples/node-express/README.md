# Acme Tasks API: Node + Express

The [Acme Tasks API](../tasks-api.md) built with `@og-auth/node` and
Express 5. The [React app](../react-tasks) and the Go worker talk to it on
`http://localhost:8091`. The [Python version](../python-fastapi) answers the
same requests on 8092.

## What it shows

| SDK feature | Where |
|---|---|
| `createVerifier` for users' tokens, audience = the app ID | [`src/main.ts:32`](src/main.ts#L32) |
| Strict mode: revoked sessions refused within seconds (`strict` + `apiKey`) | [`src/main.ts:32`](src/main.ts#L32) |
| A second verifier for machine tokens (`acceptMachineTokens`, audience = `OGAUTH_M2M_AUDIENCE`) | [`src/main.ts:33`](src/main.ts#L33) |
| `expressAuth(verifier, ...checks)` on every route, with problem+json errors | [`src/server.ts:95`](src/server.ts#L95) |
| `requirePermission`: `tasks:read`, `tasks:write`, `tasks:delete` | [`src/server.ts:97`](src/server.ts#L97) |
| Step-up: `requireMFA()` + `requireRecentAuth(300)` on the export | [`src/server.ts:158`](src/server.ts#L158) |
| `requireScope("tasks:report")` for machine tokens | [`src/server.ts:197`](src/server.ts#L197) |
| Custom `Check`s, written like the SDK's (organization required; machine tokens only) | [`src/server.ts:63`](src/server.ts#L63), [`src/server.ts:71`](src/server.ts#L71) |
| `AdminClient.sessions.revokeAllForUser` for "sign out everywhere" | [`src/main.ts:44`](src/main.ts#L44), [`src/server.ts:182`](src/server.ts#L182) |
| `verifyWebhook` on the raw body (read as text, before any JSON parsing) | [`src/server.ts:115`](src/server.ts#L115) |

Tasks are always read and written under the token's `org_id`, never under
an ID the client sends. A token in personal mode has no organization and no
permissions, so every `/api/tasks` route answers `403 insufficient_permission`.

Each verifier only accepts its own kind of token. The user verifier refuses
machine tokens. A verifier with `acceptMachineTokens` still accepts users'
tokens, so `/internal/*` also checks that the token belongs to a client and
not a session (`requireMachine`).

## Run it

You need Node 22.18 or later. It runs the TypeScript directly, with no
build step.

```sh
# Once, from the repo root: start Og-Auth, then create the demo app, roles,
# machine client and webhook. This writes examples/.env.demo.
node examples/setup.mjs

pnpm install
pnpm --filter @og-auth/example-node-express start   # or: dev, to restart on changes
```

`start` loads `../.env.demo` when it exists (`node --env-file-if-exists`).
Variables set in your shell take precedence. To run it by hand:

```sh
cd examples/node-express
node --env-file=../.env.demo --import ./ts-resolve.mjs src/main.ts
```

[`ts-resolve.mjs`](ts-resolve.mjs) is needed only inside this repo. The
workspace's `@og-auth/node` is TypeScript source with extensionless imports
(`./verifier`), and Node doesn't add extensions on its own. The published
package ships JavaScript.

| Variable | |
|---|---|
| `OGAUTH_ISSUER`, `OGAUTH_APP_ID` | Required |
| `OGAUTH_API_KEY` | Turns on strict verification and `POST /api/sessions/revoke-all` |
| `OGAUTH_WEBHOOK_SECRET` | Turns on `POST /webhooks/ogauth` |
| `OGAUTH_M2M_AUDIENCE` | Default `https://tasks-api.local` |
| `PORT` | Default `8091` |
| `HOST` | Default `127.0.0.1`. `setup.mjs` sets `0.0.0.0` so Og-Auth in Docker can deliver webhooks |
| `WEB_ORIGIN` | Allowed by CORS. Default `http://localhost:5173` |

If Og-Auth isn't reachable, the API stops at startup with
`Can't start: loading keys from … failed`.

## Try it with curl

```sh
API=http://localhost:8091
curl -i $API/healthz                                     # 204
curl -s $API/api/tasks                                   # 401 unauthenticated

# A user's token: sign in to the React app and copy it from the
# Authorization header of any /api request in the browser's network tab.
TOKEN=eyJ...
curl -s $API/api/me -H "Authorization: Bearer $TOKEN"
curl -s $API/api/tasks -H "Authorization: Bearer $TOKEN"  # 403 in personal mode
curl -s -X POST $API/api/tasks -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"title":"Write the launch post"}'
curl -s -X POST $API/api/tasks/export -H "Authorization: Bearer $TOKEN"   # mfa_required, or reauthentication_required

# A machine token (client credentials), as the Go worker gets one:
set -a; . ../.env.demo; set +a
M2M=$(curl -s -u "$OGAUTH_M2M_CLIENT_ID:$OGAUTH_M2M_CLIENT_SECRET" \
  -d grant_type=client_credentials -d scope=tasks:report "$OGAUTH_ISSUER/oauth2/token" | jq -r .access_token)
curl -s $API/internal/summary -H "Authorization: Bearer $M2M"   # 200
curl -s $API/api/me -H "Authorization: Bearer $M2M"             # 401: machine tokens can't use /api
```

## Tests

```sh
pnpm --filter @og-auth/example-node-express test
pnpm --filter @og-auth/example-node-express typecheck
```

[`src/server.test.ts`](src/server.test.ts) starts a fake Og-Auth that
serves a JWKS and the one Admin API call the app makes. It signs real
Ed25519 tokens and sends them to the app over HTTP. The tests cover every
route and error code in the contract: personal mode, organization scoping,
the delete permission, step-up, machine tokens against both verifiers,
webhook signatures, revoke-all and CORS.
