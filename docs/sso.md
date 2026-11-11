# Single sign-on (SAML 2.0)

Let a company's people sign in to your app through their own identity
provider: Okta, Microsoft Entra ID, Google Workspace, OneLogin, or any
SAML 2.0 IdP.

## Set up a connection

1. **Create the connection.** Go to Single sign-on → New connection (or
   `POST /v1/admin/sso/connections`) and enter:
   - a name;
   - the company's email domains;
   - the IdP's metadata XML, or its entity ID, SSO URL (HTTP-Redirect)
     and signing certificate.

   Optionally, choose an organization and a default role, and everyone who
   signs in through the connection joins it. To give people different roles,
   map their IdP groups to roles (see [Groups and roles](#groups-and-roles)).
2. **Configure the IdP.** Give the company's IT team the connection's
   entity ID, ACS URL and metadata URL. The IdP should send the user's
   email as the NameID or in an attribute; set "Email attribute" if it's an
   attribute.
3. **Turn it on in your app:**

   ```tsx
   <SignIn sso />   // adds "Use single sign-on"; the user types their work email
   ```

   or `client.signInWithSSO("ama@acme.com")`. The browser goes to the IdP
   and comes back to the app signed in, like social sign-in.

## Requiring single sign-on

Turn on **Require single sign-on** (`"enforce": true`) and people in the
connection's domains can sign in only through it. Everything else is
refused with `403 sso_required`:

- passwords, and password sign-ups;
- magic links and one-time codes;
- social sign-in and passkeys.

`<SignIn sso />` shows the message and offers "Use single sign-on".
Sessions that already exist continue until they end; revoke them from the
dashboard if you need them gone at once. Disabling the connection lifts
enforcement too.

The check depends only on the email's domain, so it reveals nothing about
which addresses have accounts. A password sign-in with a wrong password
still fails as a wrong password.

## Groups and roles

To set people's role in the connection's organization from their IdP
groups:

1. Set **Groups attribute** to the SAML attribute listing them (`groups` in
   Okta, `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups` in
   Entra ID).
2. Add **group mappings**, in priority order, e.g. `Engineering Leads =
   admin`, then `Engineering = member`.

At every sign-in the role follows the groups. The first mapped group the
user is in wins; otherwise they get the default role; with no default role
they leave the organization. Without mappings, people join once with the
default role, and changes you make in Og-Auth stay.

With SCIM, groups pushed by the IdP (below) take precedence over the
groups in the assertion, and roles change as soon as membership changes,
not at the next sign-in.

The name the IdP sends replaces the user's display name at each sign-in.

## How accounts are matched

- **A returning user** is found by the IdP's NameID.
- **A new NameID** is matched to an existing account with the same email,
  or a new account is created with its email already verified.
- **Unverified accounts.** If Og-Auth never verified that existing
  account's email, its password is removed first. Someone who registered
  the address without owning it loses their way in.
- **Two-step verification.** Users who enrolled it in Og-Auth are still
  asked for it.

## Security properties

- **The IdP is trusted only for the connection's domains.** An assertion
  for `ceo@other-company.com` from Acme's IdP is refused. A domain belongs
  to at most one connection per project.
- **SP-initiated by default.** A response must answer a sign-in that
  Og-Auth started (`InResponseTo`), and each one is single use. A
  connection can also accept IdP-initiated sign-in (below); a response to
  someone's SP-initiated request still can't be passed off as unsolicited,
  and each unsolicited assertion ID is accepted once.
- **Signatures are required.** Each assertion or response must be signed
  with a configured certificate. Expired assertions, assertions not yet
  valid, assertions for another audience or recipient, and tampered ones
  are all refused.
- **Pinned libraries.** XML signature handling uses `gosaml2` v0.12.0 and
  `goxmldsig` v1.6.1, with every known advisory fixed. Their XML
  round-trip validation is on.

## Sign-in from the IdP's dashboard (IdP-initiated)

People who start from the IdP's app dashboard arrive with an unsolicited
response. Accept those by naming the browser app they sign in to and the
redirect URI they land on (`idp_initiated_app_id`,
`idp_initiated_redirect_uri`, or "Sign-in started at the IdP" in the
dashboard). Without these, unsolicited responses are refused. Each
assertion is remembered until it expires, so a captured response can't be
replayed.

## Signed requests and encrypted assertions

Each connection has its own SP key, shown as the SP certificate and
published in its metadata (for signing and encryption):

- **Encrypted assertions** are decrypted with it whenever the IdP sends
  them (AES-GCM or AES-CBC, with RSA-OAEP or RSA 1.5 key transport). Give
  the IdP the SP certificate, or the metadata URL, to turn encryption on.
- **Signed AuthnRequests:** turn on `sign_requests` for IdPs that require
  them. Requests are signed in the HTTP-Redirect query string with
  RSA-SHA256.

## Single logout

When someone signs out at the IdP, it can post a signed `LogoutRequest` to
the connection's single logout URL (`/saml/{id}/slo`, HTTP-POST binding,
listed in the metadata). Their sessions that began with SSO or social
sign-in end at once, and SDKs in strict mode hear about it within seconds;
sessions they started with a password are left alone. With the IdP's
logout URL set (`idp_slo_url`), a signed `LogoutResponse` goes back to it;
otherwise the person sees a signed-out page. Only the HTTP-POST binding is
supported for incoming logout requests, and Og-Auth doesn't start logout at
the IdP when someone signs out of an app.

## Certificates

The connection shows the SHA-256 fingerprint of each IdP certificate in
use. When editing, leave the certificate out to keep the current one; send
a new list (up to five, for rotation) to replace it.

## Provisioning (SCIM 2.0)

With SCIM, the company's IdP keeps users in step: it creates them before
their first sign-in, renames them, and deactivates them when they leave.

1. **Issue a token.** On the connection, choose "Turn on SCIM" (or
   `POST /v1/admin/sso/connections/{id}/scim-token`). The token is shown
   once.
2. **Configure the IdP.** In its SCIM settings, enter:
   - base URL: `https://auth.example.com/scim/v2`;
   - authentication: bearer token, set to the token.

Supported:

- **Users:** create, read, list, replace (PUT), update (PATCH) and
  delete.
- **Filters** (RFC 7644): `eq`, `ne`, `co`, `sw`, `ew`, `gt`, `ge`, `lt`,
  `le` and `pr`, combined with `and`, `or`, `not` and parentheses. Users
  filter on `userName`, `emails` (also `emails.value` and `emails[type eq
  "work"].value`), `displayName`, `name.givenName`, `name.familyName`,
  `externalId`, `active`, `id`, `meta.created` and `meta.lastModified`;
  groups on `displayName`, `externalId`, `members.value`, `id` and the
  `meta` times. Text matches ignore case.
- **Sorting:** `sortBy` (`userName`, `displayName`, `meta.created`,
  `meta.lastModified`, `id`; for groups also `externalId`) and
  `sortOrder=descending`.
- **Versions (ETags):** every resource has `meta.version` and an `ETag`
  header. `If-Match` on PUT, PATCH or DELETE refuses a stale change with
  412; `If-None-Match` on a read answers 304 when nothing changed.
- **Bulk:** `POST /scim/v2/Bulk`, up to 100 operations or 1 MiB, run in
  order. Refer to a resource created earlier in the request as
  `bulkId:<id>`, in paths and in group members. `failOnErrors` stops after
  that many failures.
- **Groups:** create, read, list (`excludedAttributes=members`), replace, PATCH (add or
  remove members, including `members[value eq "..."]`, rename) and delete.
  Members must be users of this connection. With group mappings, members'
  roles follow their groups immediately.
- **Attributes:** `userName` (the email), `name.givenName`,
  `name.familyName`, `displayName`, `externalId` and `active`. Other
  attributes are accepted and ignored.
- **Deactivation.** `active: false` disables the account and ends all of
  its sessions at once. Strict-mode SDKs see the revocation within
  seconds.
- **IdP dialects.** Both Okta's and Entra ID's PATCH forms work,
  including `"active": "False"` sent as a string.

The token can only see and change users whose email is in the
connection's domains. Other users are invisible to it, and creating a user
outside those domains is refused.
