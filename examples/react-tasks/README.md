# Acme Tasks web app: React

A Vite + React 19 single-page app for the [Acme Tasks API](../tasks-api.md),
built with `@og-auth/react`. It works with either backend: the
[Node API](../node-express) (port 8091, the default) or the
[Python API](../python-fastapi) (8092).

## Run it

```sh
# Once, from the repo root: start Og-Auth, then create the demo app, roles,
# organization and webhook. This writes examples/.env.demo.
node examples/setup.mjs

pnpm install
pnpm --filter @og-auth/example-node-express start    # the API, in another terminal
pnpm --filter @og-auth/example-react-tasks dev       # http://localhost:5173
```

| Variable | Default | |
|---|---|---|
| `VITE_OGAUTH_ISSUER` | `http://localhost:8080` | The Og-Auth server |
| `VITE_OGAUTH_APP_ID` | none | The Acme Tasks app's ID |
| `VITE_API_URL` | `http://localhost:8091` | Set to `http://localhost:8092` for the Python API |

[`vite.config.ts`](vite.config.ts) reads `examples/.env.demo` and uses its
`VITE_*` values, or else its `OGAUTH_ISSUER` and `OGAUTH_APP_ID`. Variables
from your shell win. Only these public values reach the browser bundle. The
API key and the secrets in the same file are never copied. The dev server
always uses port 5173, because that is the origin the API allows and the one
registered on the Og-Auth app:

```sh
VITE_API_URL=http://localhost:8092 pnpm --filter @og-auth/example-react-tasks dev
```

## What it shows

| Where | SDK feature |
|---|---|
| [`main.tsx`](src/main.tsx) | `<OgAuthProvider issuer appId>` around the app |
| [`App.tsx`](src/App.tsx) | `<SignedIn>` / `<SignedOut>`. `<SignIn signUpUrl="#sign-up">` and `<SignUp signInUrl="#sign-in">` link to each other through the URL hash. The header has `<OrganizationSwitcher>` and `<UserButton onManageAccount>` |
| [`api.ts`](src/api.ts) | `useSession().fetch` adds the access token to every API call, and on a 401 it refreshes the token and retries once. Every problem `code` in the contract gets friendly copy here |
| [`panels/Tasks.tsx`](src/panels/Tasks.tsx) | `useOrganization()` detects personal mode and points you to the switcher. `<RequireRole role="tasks:admin">` hides Delete from members. The app still handles a `403` from the API, because hiding a button isn't access control |
| [`panels/Export.tsx`](src/panels/Export.tsx) | Step-up. On `mfa_required`, `useOgAuth().listMfaFactors()` checks for an authenticator. `<MfaSetup>` adds one if needed, then you confirm with a code. On `reauthentication_required`, a "Confirm it's you" form calls `useOgAuth().reauthenticate({ password })` or `({ totp })`, and the export is retried with the new token |
| [`panels/Token.tsx`](src/panels/Token.tsx) | "What your API sees": `GET /api/me`, reloaded whenever the SDK replaces the token (refresh, organization switch, step-up), with a live expiry countdown |
| [`panels/Account.tsx`](src/panels/Account.tsx) | `<UserProfile>` (a whole account page). `<SessionList>` on its own. "Sign out everywhere" calls the API's `POST /api/sessions/revoke-all` (the API uses the Admin API), then `useSession().signOut()`. A `503 not_configured` gets an explanation |
| [`panels/Activity.tsx`](src/panels/Activity.tsx) | `GET /api/activity`, the webhook events the API verified. It polls every 4 seconds while the tab is visible |
| [`styles.css`](src/styles.css) | The SDK components are themed by setting the `--ogauth-*` variables on `.ogauth-root` to the app's tokens. They follow light and dark mode with the rest of the page, with no `appearance` prop |

Error and status messages are in `aria-live` regions. The tabs follow the
ARIA tabs pattern (arrow keys, Home and End), and every input has a label.
The layout works down to 390px wide.

## Step-up, end to end

1. Switch to the demo organization as a `tasks:admin`, then open **Export**.
2. A password-only session gets `mfa_required`. Set up an authenticator in
   the form shown, then enter a code from it. The new token has `mfa` in
   `amr` and a fresh `auth_time`, and the export goes through.
3. Wait 5 minutes and export again. This time the API answers
   `reauthentication_required`, and your password or a code is enough.

The **Token** tab shows the `mfa` and `auth_time` changes as they happen.

## Build

```sh
pnpm --filter @og-auth/example-react-tasks typecheck
pnpm --filter @og-auth/example-react-tasks build
```

## Sandbox build

The same app can run with no server at all, for the docs site's "Try it"
link:

```sh
pnpm --filter @og-auth/example-react-tasks dev:sandbox     # http://localhost:5174
pnpm --filter @og-auth/example-react-tasks build:sandbox   # → dist-sandbox/, base "./"
```

`--mode sandbox` loads [`src/sandbox`](src/sandbox) instead of talking to
Og-Auth and the API. The normal `dev` and `build` never bundle it, and the
sandbox build reads no environment (not `.env.demo`), so no secret can reach
the public bundle.

| | In the sandbox |
|---|---|
| `@og-auth/react`, `@og-auth/js` | The real SDKs. The client is created with `createOgAuth({ issuer, appId, fetch })` |
| The Tasks API | [`tasks-api.ts`](src/sandbox/tasks-api.ts): the Node API's routes on the real `@og-auth/node` (strict verifier, `verifyWebhook`, `AdminClient`), with the Node demo's `store.ts` |
| Og-Auth | Simulated in memory ([`og-auth.ts`](src/sandbox/og-auth.ts)): real Ed25519-signed tokens and JWKS, RFC 6238 TOTP, recovery codes, refresh cookie and CSRF, organizations, the revocation snapshot and stream, HMAC-signed webhooks, client credentials. No passkeys or social/SSO sign-in |
| Email | The Sandbox inbox |
| The network | [`net.ts`](src/sandbox/net.ts): one in-page router per caller, with 80–200 ms of latency, recorded in the network inspector. Nothing goes over the wire |
| The Go worker | A TypeScript port of its steps ([`worker.ts`](src/sandbox/worker.ts)), shown beside the Go source |

Everything lives in the tab's memory; reloading resets it. Serve
`dist-sandbox/` from any sub-path. A `?back=<same-origin URL>` parameter
adds a "Back to the docs" link to the banner.
