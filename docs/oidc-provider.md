# Sign in with your product (OIDC provider)

Og-Auth can act as an OpenID Connect provider, so other apps can offer
"Sign in with <your product>". The relying parties can be your own
services or third parties. Any standard OIDC client library works with it.

## Setup

1. **Portal app.** Pick a browser app (spa or web) of the project with an
   App URL. Its page renders `<OAuthConsent>`, and that is where users sign
   in and approve requests:

   ```tsx
   <OgAuthProvider issuer={issuer} appId={portalAppId}>
     <OAuthConsent>
       <YourHomePage />
     </OAuthConsent>
   </OgAuthProvider>
   ```

   Every sign-in method the project supports works there: passwords,
   passkeys, magic links, social sign-in and two-step verification.

2. **Turn the provider on.** Choose that app under Apps → "Sign in with
   this project" (or `PUT /v1/admin/oidc {"portal_app_id": …}`).

3. **Register each relying party** as an app of type "Third-party app"
   (`oidc`), with its exact redirect URIs.
   - **Server-side apps** should be confidential. "Add client secret"
     shows the secret once.
   - **Browser and mobile apps** stay public: they have no secret and rely
     on PKCE.

4. **Configure the relying party.** Give it:
   - the discovery URL, `https://auth.example.com/.well-known/openid-configuration`;
   - its client ID (the app ID);
   - its client secret, if it has one.

## What the relying party gets

| Scope | Gives |
|---|---|
| `openid` (required) | An ID token: `sub` (user ID), `auth_time`, `amr`, `acr`, `nonce`, `sid` |
| `email` | `email`, `email_verified` |
| `profile` | `name`, `picture`, `locale`, `updated_at` |
| `offline_access` | A refresh token. Refresh tokens rotate, and reuse revokes the session. |

Metadata, roles and organizations are never shared with relying parties.

## Endpoints

| Endpoint | Notes |
|---|---|
| `GET /oauth2/authorize` | Code flow only. PKCE with S256 is required for every client. Supports `prompt=login`, `prompt=consent`, `prompt=none` and `max_age`. |
| `POST /oauth2/token` | `authorization_code` and `refresh_token` grants. Client authentication is `client_secret_basic`, `client_secret_post`, or `none` for public clients. |
| `GET` or `POST /oauth2/userinfo` | The claims the granted scopes allow |
| `POST /oauth2/revoke` | RFC 7009. Ends the relying party's session. |
| `POST /oauth2/introspect` | RFC 7662, for confidential clients. Only the client's own live tokens are `active`. |
| `GET /oauth2/logout` | RP-initiated logout. `id_token_hint` names the session to end; then `post_logout_redirect_uri` (registered) with `state`, or a signed-out page. |
| `POST /oauth2/par` | Pushed authorization requests (RFC 9126). Send the browser to `/oauth2/authorize?client_id=…&request_uri=…`. |
| `POST /oauth2/register` | Dynamic client registration (RFC 7591), with an API key holding `apps:write` as the initial access token. |

By default every project shares the same issuer and signing keys; a
project can have [its own](projects.md#a-projects-own-issuer). A relying
party belongs to one project, and only that project's users can sign in to
it.

## Silent sign-in (prompt=none)

With `prompt=none` the browser still goes to the portal, which answers
without showing anything: a code when the user is signed in to the portal
and has already approved every requested scope, otherwise an error:

| Error | Why |
|---|---|
| `login_required` | Nobody is signed in to the portal, or `max_age` has passed. |
| `consent_required` | The user hasn't approved these scopes for this app. |
| `interaction_required` | The app's MFA policy needs two-step verification the session lacks. |

`<OAuthConsent>` (and the hosted pages) handle this. A custom portal sees
`og_prompt=none` in its URL, and either approves with the signed-in user or,
with nobody signed in, calls
`POST /v1/oauth2/requests/{id}/silent-failure`.

## Security properties

- **Relying-party tokens are delegated.** They open `/oauth2/userinfo` and
  nothing else. The user API and the Admin API refuse them, so a relying
  party can never change a user's password, email or two-step settings.
- **No direct sign-in.** A relying party can't be used as a first-party
  app; for example, a password sign-in with its ID is refused. Its origins
  never get credentialed (cookie-bearing) CORS. The protocol endpoints
  allow any origin, without credentials.
- **Redirect URIs** match exactly. An unknown client or unregistered
  redirect is shown to the user as an error, never redirected to.
- **Responses carry `iss`** (RFC 9207), which guards against mix-up
  attacks.
- **Codes** are single-use and expire after 60 seconds. They're bound to
  the client, the redirect URI and the PKCE challenge.
- **Users stay in control.** They see "Connected apps" in `<UserProfile>`,
  and "Remove access" withdraws consent and signs that app out.

## Relying-party options

Per client (Apps → Sign-in options, or
`PUT /v1/admin/apps/{id}/oidc-client`):

- **`subject_type: pairwise`** gives the client its own stable ID for each
  user, in the ID token, userinfo, its access tokens and introspection.
  Two pairwise clients can't match their users up. The ID is derived from
  the master key, so changing the master key changes it.
- **`post_logout_redirect_uris`** are where RP-initiated logout may return.
- **`backchannel_logout_uri`** receives a logout token (`POST`,
  `logout_token=…`, typ `logout+jwt`, with `sid`) within seconds of any of
  the client's sessions ending, however it ended: logout, revocation,
  sign-out everywhere, or the user removing the app. Each session is
  announced once; failed deliveries are retried up to five times.

## Not supported

- **Request objects (JAR)** and the **`claims` parameter**. Pushed
  authorization requests already keep request parameters out of the
  browser and checked up front, and scopes decide the claims. Discovery
  says so (`request_parameter_supported` and
  `claims_parameter_supported` are false).
- **Client management (RFC 7592).** Registered clients are managed through
  the Admin API.
