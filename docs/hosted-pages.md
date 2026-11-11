# Hosted sign-in pages

Apps that aren't written in React don't have to build sign-in forms. Og-Auth
serves its own pages at `/hosted/`: sign-in (password, magic link, passkey,
social, SSO), sign-up, password reset, two-step verification, consent, and
an account page where people manage their profile, security and devices.
Your app reaches them through standard **OpenID Connect**, so any OIDC
client library works, whether it's Rails, Django, Laravel, Spring or ASP.NET.

## Turn them on

In the dashboard, open **Apps**. Under "Sign in with this project", choose
**Og-Auth hosted pages** as the portal. Or use the API:

```sh
curl -X PUT "$OG/v1/admin/oidc" -H "Authorization: Bearer $KEY" -d '{"hosted": true}'
```

This creates a browser app named after the project, with the app URL
`https://auth.example.com/hosted/?app=<id>`, and makes it the portal.
Emailed links (confirm email, reset password, magic links) for that app
open the hosted pages too.

## Connect your app

1. Create an app of type **Third-party app (OpenID Connect)** with your
   callback URL as its redirect URI, and give it a client secret if it runs
   on a server.
2. Point your OIDC library at the discovery URL,
   `https://auth.example.com/.well-known/openid-configuration`, with the
   app's ID as client ID.

People who sign in are sent to the hosted pages, sign in or sign up, approve
your app once, and come back with a code that your library exchanges for an
ID token and access token (code flow with PKCE). Redirect URIs must match
exactly. See [oidc-provider.md](oidc-provider.md) for scopes, refresh tokens
and revocation.

## What the pages look like

The pages use the React components from `@og-auth/react`, with the
project's name at the top, and follow the browser's light or dark setting.
They are served with a strict Content Security Policy (scripts and API
calls from Og-Auth's own origin only, no framing) and `no-referrer`.

Branding beyond the name (logo, colours) is not configurable yet; see
GAP-031 in [gaps.md](gaps.md).
