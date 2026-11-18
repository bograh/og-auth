# Quickstart

From nothing to a protected Go API and a React sign-in page. You need
Docker, Go 1.26+ and Node 22+ with pnpm.

## 1. Run Og-Auth

```sh
git clone <this repository> og-auth && cd og-auth
cp .env.example .env
# Put a fresh key in .env:
echo "OGAUTH_MASTER_KEY=$(openssl rand -base64 32)" >> .env
docker compose up --build -d
curl -s localhost:8080/readyz     # {"checks":{"postgres":"ok","redis":"ok"},"status":"ok"}
```

This starts Og-Auth with its admin dashboard, PostgreSQL, Redis, and
Mailpit, which catches every email at <http://localhost:8025>.

## 2. Create the first operator

```sh
docker compose exec og-auth /og-auth admin create -email you@example.com
```

You are asked for a password (at least 10 characters). Open
<http://localhost:8080/dashboard/>, sign in, and set up two-step
verification when asked. The dashboard requires it.

## 3. Register your app

In the dashboard, go to **Apps → New app**:

| Field | Value |
|---|---|
| Name | My Shop |
| Type | Single-page app (browser) |
| App URL | `http://localhost:5173/` |
| Allowed origins | `http://localhost:5173` |

Copy the **App ID**.

Then go to **API keys → New API key**, tick only `revocations:read`, and
copy the key. It is shown once.

## 4. Protect a Go API

```sh
go get github.com/og-auth/og-auth-go
```

```go
v, err := ogauth.NewVerifier(ctx, ogauth.Config{
    Issuer:   "http://localhost:8080",
    Audience: "<app id>",
    Strict:   true,               // reject revoked sessions within seconds
    APIKey:   os.Getenv("OGAUTH_API_KEY"),
})
if err != nil { log.Fatal(err) }
defer v.Close()

r := chi.NewRouter()
r.Use(v.Middleware())
r.Get("/api/orders", func(w http.ResponseWriter, r *http.Request) {
    claims, _ := ogauth.FromContext(r.Context())
    fmt.Fprintf(w, "orders for %s", claims.Subject)
})
r.With(ogauth.RequireMFA()).Post("/api/payouts", payouts)
```

Tokens are verified locally, without a network call per request.

## 5. Add sign-in to React

```sh
pnpm add @og-auth/react
```

```tsx
import { OgAuthProvider, SignedIn, SignedOut, SignIn, UserButton, useSession } from "@og-auth/react";

function Orders() {
  const { fetch } = useSession(); // attaches the token, refreshes it when needed
  // fetch("http://localhost:8090/api/orders") …
}

export function App() {
  return (
    <OgAuthProvider issuer="http://localhost:8080" appId="<app id>">
      <SignedIn><UserButton /><Orders /></SignedIn>
      <SignedOut><SignIn /></SignedOut>
    </OgAuthProvider>
  );
}
```

Sign up in your app, confirm the email from Mailpit, and sign in.

## 6. See revocation work

In the dashboard, open your user and click **Sign out everywhere**. Within a
second, your Go API answers `401` to the old token, and a reload of your app
shows the sign-in form.

## The complete example

[`examples/go-react`](../examples/go-react) is this quickstart as runnable
code, and CI drives it in a real browser to check the whole flow.

## Next steps

- **Demo apps.** *Acme Tasks* is one small product built with every SDK:
  a React app, the same API in Node.js and Python, and a Go worker using
  machine-to-machine tokens. Try it in your browser or run it locally
  ([examples.md](examples.md)).
- **Account page.** Add `<UserProfile />`. It covers passkeys, two-step
  verification, linked accounts, devices and data download.
- **Organizations.** Turn on multi-tenancy with organizations and roles
  ([organizations.md](organizations.md)).
- **Webhooks.** Get notified of user and session changes
  ([webhooks.md](webhooks.md)).
- **Node.js and Next.js.** Protect a Node API ([sdk-node.md](sdk-node.md))
  or a Next.js app ([nextjs.md](nextjs.md)).
- **Kubernetes.** Deploy with the Helm chart ([kubernetes.md](kubernetes.md)).
