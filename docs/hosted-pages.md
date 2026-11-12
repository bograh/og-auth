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

The pages use the React components from `@og-auth/react`, with the app's
logo (or its initial) and name at the top, and follow the browser's light or
dark setting. An app that sets its own background colour gets the light
components on it.
They are served with a strict Content Security Policy (scripts and API
calls from Og-Auth's own origin only, no framing) and `no-referrer`.

## Branding

Give the hosted pages' app an appearance (Apps → Appearance, or
`PUT /v1/admin/apps/{id}/appearance`):

| Field | Effect |
|---|---|
| `logo_url` | An https image shown above the forms. |
| `color_primary`, `color_primary_text` | Button colour and its text, as `#rrggbb`. |
| `color_background` | The page background. |
| `locale` | The page's language tag, such as `fr`. |
| `strings` | Replacement texts by key, the same keys as the React SDK's `localization` (for example `signInTitle`). Texts with values use `{1}`, `{2}`…: `"continueWith": "Continuer avec {1}"`. |

The appearance is public: it comes with the app's public information
(`GET /v1/apps/{id}`), so your own pages can apply it too. Unknown text
keys are ignored. Og-Auth ships English texts only, so for another
language supply every text you use.

## Custom domains

A project with [its own issuer](projects.md#a-projects-own-issuer) can be
served on a domain of its own, such as `auth.acme.com`. Its issuer then
becomes `https://auth.acme.com` and the whole API answers there.

1. Point the domain's DNS at Og-Auth, and terminate TLS for it in front of
   Og-Auth (your ingress or load balancer), passing the `Host` header
   through.
2. Set it under Settings → Token issuer, or
   `PUT /v1/admin/project-issuer {"own_issuer": true, "custom_domain": "auth.acme.com"}`.

The hosted pages move to the domain, so people see the project's own
address, and passkeys can use the domain (set `webauthn_rp_id` in the
[project settings](projects.md#project-settings)). Tokens issued under the
project's `/p/{slug}` issuer stay valid until they expire. Each domain
belongs to one project.
