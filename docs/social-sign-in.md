# Social sign-in

People can sign in with an account they already have. Configure providers
under **Social sign-in** in the dashboard (or `/v1/admin/providers`).
Register the callback URL the dashboard shows with each provider:
`https://auth.example.com/v1/oauth/{provider}/callback`.

| Provider | `{provider}` | What it needs |
|---|---|---|
| Google | `google` | Client ID and secret |
| GitHub | `github` | Client ID and secret |
| Microsoft | `microsoft` | Client ID and secret, and a tenant |
| Apple | `apple` | Services ID, team ID, key ID and the key's `.p8` file |
| Any OpenID Connect provider | its slug | Issuer URL, client ID and secret |

Every flow uses PKCE (S256), `state` and `nonce`. For OpenID Connect
providers the ID token is fully verified (signature through the provider's
JWKS, issuer, audience, expiry and nonce), and it is the only source of
identity. An address the provider does not mark as verified is refused
(`email_not_verified`).

## Microsoft

- **Tenant:** `common` (any Microsoft account), `organizations` (work and
  school accounts only), `consumers`, or your own tenant ID. For
  multi-tenant settings, each token's issuer must name its own tenant
  (`tid`).
- **Verified addresses.** Entra ID lets a directory's admins put any
  address on an account. So Og-Auth trusts an address only when Microsoft
  marks the domain's owner as verified, via the `xms_edov` optional claim,
  or when it comes from a personal Microsoft account. Without it,
  attackers could sign in as your users (the "nOAuth" attack). In the app
  registration, add the optional claims `email` and `xms_edov` to the ID
  token.

## Apple

1. In Apple Developer, create a **Services ID** (that is the client ID) and
   add the callback URL as a return URL.
2. Create a **Sign in with Apple key** and download the `.p8` file.
3. In the dashboard, enter the services ID, team ID and key ID, and paste
   the `.p8` file as the private key.

Og-Auth signs a fresh client secret (an ES256 JWT, valid for five minutes)
for every exchange, so there is no six-month secret to rotate. Apple posts
the result back (`response_mode=form_post`) and sends the person's name
only on their first sign-in; Og-Auth keeps it as the display name. Hidden
"Hide my email" relay addresses work like any other address.

## Generic OpenID Connect

Any provider with a discovery document works: Keycloak, Auth0, Okta
(OIDC), Zitadel, GitLab, and others. Give it:

- a **slug** for URLs, e.g. `acme-keycloak` (it can't be changed later);
- a **name** for the button, e.g. "Acme ID";
- the **issuer**: Og-Auth reads `{issuer}/.well-known/openid-configuration`.

Apps list these providers in `oidc_providers` of `GET /v1/apps/{app_id}`.
`<SignIn>` shows a "Continue with {name}" button for each.

## Native apps (mobile, desktop, CLI)

Native apps can't hold a cookie, and a custom URL scheme can be claimed by
another app. So they use the RFC 8252 pattern:

1. Create a PKCE verifier and its S256 challenge, then open the system
   browser (ASWebAuthenticationSession, Custom Tabs, or the default
   browser):

   ```
   GET /v1/oauth/google/authorize?app_id=…&redirect_uri=com.example.app:/oauth2redirect
       &state=…&code_challenge=…&code_challenge_method=S256
   ```

   `redirect_uri` must be registered on the app. A custom scheme, a
   claimed https link, or a loopback address (`http://127.0.0.1:port/…`)
   all work.
2. The browser comes back to `redirect_uri` with `og_action=oauth_code`,
   `og_token` and your `state`. Check the state.
3. Exchange the code with the verifier, within two minutes:

   ```
   POST /v1/oauth/token
   {"app_id": "…", "code": "<og_token>", "code_verifier": "…"}
   ```

   The answer is the same as a password sign-in: tokens in the body
   (store the refresh token in the Keychain or Keystore), or
   `mfa_required` or `mfa_enrollment_required`, with the next step to
   finish.

The code works once. A wrong verifier burns it, so an app that intercepts
the redirect gets nothing.
