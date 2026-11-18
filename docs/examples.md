# Demo apps

**Acme Tasks** is a to-do list per organization, built once with every SDK.
Try it in your browser first, then run the real thing on your machine.

## Try it in your browser

[Open the sandbox](pathname:///playground/). It runs the demo's React app
in your tab, with nothing to install:

- **Real:** the React SDK and its components drive the app. The Tasks API
  is the Node.js demo's logic, and `@og-auth/node` verifies every request
  with real EdDSA signatures, strict revocation and signed webhooks.
- **Simulated:** Og-Auth itself, in memory. Emails go to a sandbox inbox,
  and the current two-step verification code is shown on screen. Passkeys
  and social sign-in aren't available. Reloading the page starts over.

The network panel shows every request between the browser, Og-Auth and the
API, with the access tokens decoded. To see each SDK feature, follow the
checklist in the sandbox:

1. Sign up, then confirm your email from the sandbox inbox.
2. Make yourself an admin of the *Acme* organization, and switch to it.
   Your token now carries the `tasks:admin` role and its permissions.
3. Add, complete and delete tasks. The API checks a permission for each.
4. Export the tasks. The API asks for two-step verification and a recent
   sign-in (step-up).
5. Run the worker. It gets a machine token with the client credentials
   grant and reads a report only machine tokens can reach.
6. Sign out everywhere. The API's strict verifier refuses the old token
   within seconds, not when it expires.

## Run it on your machine

The demos live in [`examples/`](../examples/README.md), which explains how
to start Og-Auth with Docker Compose and set everything up with one script.

| Demo | SDK | What it shows |
|---|---|---|
| [`react-tasks`](../examples/react-tasks/README.md) | [JavaScript and React](sdk-js.md) | Sign-in and sign-up components, organization switcher, role-gated UI, authenticated `fetch`, step-up, account page |
| [`node-express`](../examples/node-express/README.md) | [Node.js](sdk-node.md) | Express middleware, permission, MFA and recent-auth checks, strict revocation, machine tokens, Admin API, webhooks |
| [`python-fastapi`](../examples/python-fastapi/README.md) | [Python](sdk-python.md) | The same API with FastAPI dependencies and the async verifier |
| [`go-worker`](../examples/go-worker/README.md) | [Go](sdk-go.md) | Machine-to-machine tokens, cached and renewed |
| [`nextjs`](../examples/nextjs/README.md) | [Next.js](nextjs.md) | Server components, route handlers and `proxy.ts` |

The Node.js and Python APIs follow one [contract](../examples/tasks-api.md),
so the web app and the worker work with either.
