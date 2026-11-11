# Next.js (App Router)

```tsx
// app/layout.tsx
import { OgAuthProvider } from "@og-auth/nextjs";

export default function RootLayout({ children }) {
  return (
    <html><body>
      <OgAuthProvider issuer={process.env.NEXT_PUBLIC_OGAUTH_ISSUER} appId={process.env.NEXT_PUBLIC_OGAUTH_APP_ID}>
        {children}
      </OgAuthProvider>
    </body></html>
  );
}
```

The browser mirrors the short-lived access token into an `og_session`
cookie (`SameSite=Lax`, `Secure` on https) so the server can read it. The
refresh token never leaves its HttpOnly cookie on the Og-Auth domain.

Set `OGAUTH_ISSUER` and `OGAUTH_APP_ID` for the server-side helpers below.

## Server components and route handlers

```ts
import { getAuth, withAuth } from "@og-auth/nextjs/server";

export default async function Page() {
  const auth = await getAuth(); // claims or null
  if (!auth) redirect("/sign-in");
  return <p>Hello {auth.sub}</p>;
}

export const POST = withAuth(async (req, { auth }) => Response.json({ ok: auth.sub }));
```

`withAuth` refuses state-changing requests authenticated only by the
cookie, unless they come from your own origin. Browsers attach cookies to
cross-site requests, so without this check any site could make your users
post to your routes (CSRF). A request with an `Authorization: Bearer`
header is accepted from anywhere.

## Middleware

```ts
// proxy.ts (Next.js 16; middleware.ts on earlier versions)
import { authMiddleware } from "@og-auth/nextjs/server";
export default authMiddleware({ publicRoutes: ["/", "/pricing", "/blog"], signInUrl: "/sign-in" });
```

- **Edge runtime:** it runs there. Signed-out visitors are redirected to
  `signInUrl?redirect_url=<path>`.
- **No open redirects:** `redirect_url` is always a path on your own site.
- **Public routes:** a string covers that path and everything below it,
  and `"/"` matches only the home page.

## After signing in

Send the browser on with a full page load, not `router.replace`:

```tsx
<SignIn onSignedIn={() => window.location.replace(target)} />
```

The client router may still hold the redirect it got for the protected
page while signed out, and replay it instead of asking the server again.

## Example

[`examples/nextjs`](../examples/nextjs) has all of the above in one app.
CI builds it and drives it in Chromium: the proxy redirect, sign-in, a
server component reading the session, a route handler, and a refused
cross-site post.
