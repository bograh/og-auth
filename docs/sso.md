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
   signs in through the connection joins it.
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
- **SP-initiated only.** Every response must answer a sign-in that Og-Auth
  started (`InResponseTo`), and each one is single use. Unsolicited
  (IdP-initiated) and replayed responses are refused.
- **Signatures are required.** Each assertion or response must be signed
  with a configured certificate. Expired assertions, assertions not yet
  valid, assertions for another audience or recipient, and tampered ones
  are all refused.
- **Pinned libraries.** XML signature handling uses `gosaml2` v0.12.0 and
  `goxmldsig` v1.6.1, with every known advisory fixed. Their XML
  round-trip validation is on.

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

- **Users:** create, read, list with `filter=userName eq "..."`,
  replace (PUT), update (PATCH), and delete.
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
