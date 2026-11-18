# Examples

Demo projects that show each Og-Auth SDK in a small, realistic app.

## Acme Tasks: one product, every SDK

A to-do list per organization, built so each piece shows a different SDK.
To try it without installing anything, open the sandbox from the docs site
(*Try it* in the top bar): `react-tasks` built in sandbox mode, with the
real React and Node.js SDKs against an Og-Auth simulated in your browser
(`pnpm --filter @og-auth/example-react-tasks dev:sandbox` runs it locally).
The two APIs follow the same [contract](tasks-api.md), so the web app and the
worker work with either one.

```text
                 ┌──────────────────────────┐
  browser ──────▶│ react-tasks  (5173)      │  @og-auth/react
                 └────────────┬─────────────┘
                   user token │ Authorization: Bearer …
             ┌────────────────┴────────────────┐
             ▼                                 ▼
  ┌──────────────────────┐          ┌──────────────────────┐
  │ node-express (8091)  │    or    │ python-fastapi (8092)│
  │ @og-auth/node        │          │ ogauth               │
  └──────────────────────┘          └──────────────────────┘
             ▲  machine token (client credentials, scope tasks:report)
  ┌──────────┴───────────┐
  │ go-worker            │  og-auth-go
  └──────────────────────┘
        Og-Auth (8080) signs the tokens, sends webhooks to the API,
        and answers its Admin API calls.
```

| Demo | SDK | What it shows |
|---|---|---|
| [`react-tasks`](react-tasks) | `@og-auth/react` | Prebuilt sign-in and sign-up, user button, organization switcher, role-gated UI, authenticated `fetch`, step-up (two-step verification and re-authentication), profile, sessions |
| [`node-express`](node-express) | `@og-auth/node` | Express middleware, permission, MFA and recent-auth checks, strict revocation, machine tokens, Admin API, signed webhooks |
| [`python-fastapi`](python-fastapi) | `ogauth` | The same API with FastAPI dependencies and the async verifier |
| [`go-worker`](go-worker) | `og-auth-go` | Machine-to-machine tokens with the client credentials grant, cached and renewed |

### Run it

You need Docker, Node 22+ with pnpm, and for the other demos Go 1.26+ or
Python 3.11+ with uv. From the repository root:

**1. Start Og-Auth**, with webhooks allowed to reach your machine:

```sh
cp .env.example .env
echo "OGAUTH_MASTER_KEY=$(openssl rand -base64 32)" >> .env
docker compose -f docker-compose.yml -f examples/docker-compose.demo.yml up --build -d
docker compose exec og-auth /og-auth admin create -email you@example.com
```

**2. Create an Admin API key.** Sign in to <http://localhost:8080/dashboard/>,
go to **API keys → New API key**, and tick `apps:write`, `roles:write`,
`orgs:write`, `webhooks:write`, `api_keys:write`, `users:read`,
`revocations:read` and `sessions:write` (a key can only grant scopes it
holds, and setup gives the demo APIs a key with the last two).

**3. Provision the demo.** This creates the *Acme Tasks* app, the
`tasks:admin` and `tasks:member` roles, the *Acme* organization, a machine
app for the worker, an API key for the APIs and a webhook endpoint, then
writes them all to `examples/.env.demo` (git-ignored). The file also sets
`HOST=0.0.0.0`, so Og-Auth inside Docker can deliver webhooks to the APIs:

```sh
OGAUTH_ADMIN_KEY=<the key> node examples/setup.mjs
```

The webhook goes to the Node API. For the Python one, add
`--webhook-url http://host.docker.internal:8092/webhooks/ogauth`.

**4. Start an API and the web app**, in two terminals:

```sh
pnpm install
pnpm --filter @og-auth/example-node-express start        # API on :8091
pnpm --filter @og-auth/example-react-tasks dev           # app on :5173
```

Or the Python API instead of the Node one:

```sh
cd examples/python-fastapi && set -a && . ../.env.demo && set +a && uv run python -m app   # API on :8092
VITE_API_URL=http://localhost:8092 pnpm --filter @og-auth/example-react-tasks dev
```

**5. Try it.** Open <http://localhost:5173> and sign up (the confirmation
email lands in Mailpit at <http://localhost:8025>). Tasks live in an
organization, so make yourself an admin of Acme:

```sh
OGAUTH_ADMIN_KEY=<the key> node examples/setup.mjs grant <your email>
```

Pick **Acme** in the organization switcher. Now you can add, complete and
delete tasks. **Export** asks for two-step verification and a recent
sign-in. **Activity** shows the webhooks Og-Auth sent. Then run the worker:

```sh
cd examples/go-worker && set -a && . ../.env.demo && set +a && go run .
```

## Other examples

| Example | What it shows |
|---|---|
| [`go-react`](go-react) | The quickstart's app: a chi API with the Go SDK's middleware and a minimal React page. The dashboard's end-to-end tests drive it |
| [`nextjs`](nextjs) | `@og-auth/nextjs`: server components, route handlers and `proxy.ts` |
