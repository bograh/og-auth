# Next.js example

An App Router app using `@og-auth/nextjs`: sign-in with `<SignIn>`, a
server component reading the session (`getAuth`), a route handler
(`withAuth`), and `proxy.ts` sending signed-out visitors to `/sign-in`.

```sh
# Create an "spa" app in Og-Auth whose allowed origin is http://localhost:3000.
pnpm --filter @og-auth/example-nextjs build
OGAUTH_ISSUER=http://localhost:8080 OGAUTH_APP_ID=<app id> pnpm --filter @og-auth/example-nextjs start
```

The layout reads `OGAUTH_ISSUER` and `OGAUTH_APP_ID` when serving, so one
build works against any server. `dashboard/e2e/nextjs.e2e.ts` drives it in
a real browser in CI.
