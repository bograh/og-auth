# Two-step verification policies

Two-step verification (an authenticator app or a passkey, with recovery
codes) is optional by default. A policy makes it required (AUTH-11). It
applies to a user when any of these is true:

| Where | Setting | Who it covers |
|---|---|---|
| App | `mfa_policy: "required"` | Everyone signing in to that app |
| Role | `requires_mfa: true` | Users holding the role globally, or in any organization |
| Organization | `requires_mfa: true` | Every member of the organization |

Set them in the dashboard (Apps, Roles, an organization's page) or through
the Admin API:

```sh
curl -X PATCH "$OG/v1/admin/apps/$APP_ID" -H "Authorization: Bearer $KEY" \
  -d '{"mfa_policy": "required"}'
curl -X PATCH "$OG/v1/admin/roles/$ROLE_ID" -H "Authorization: Bearer $KEY" \
  -d '{"requires_mfa": true}'
```

## At sign-in

Users who already have a second factor see the usual challenge. Users
caught by a policy who have none get no tokens. Sign-in answers:

```json
{ "status": "mfa_enrollment_required", "mfa_token": "…" }
```

No session exists yet, so there is no half-privileged token to misuse. The
`mfa_token` is single-purpose and lasts 15 minutes, for five wrong codes:

1. `POST /v1/mfa/enrollment/totp` with `{"mfa_token"}` returns the
   authenticator secret and `otpauth_uri` (render it as a QR code).
2. `POST /v1/mfa/enrollment/totp/confirm` with `{"mfa_token", "factor_id",
   "code"}` activates the factor and signs in. The answer is the usual
   tokens plus `recovery_codes`, which are shown once.

Or with a passkey: `POST /v1/mfa/enrollment/passkey` with `{"mfa_token"}`
returns options for `navigator.credentials.create()`, and
`POST /v1/mfa/enrollment/passkey/confirm` with `{"mfa_token",
"challenge_id", "credential"}` stores it and signs in. The token is used up
by the confirm step either way.

The React `<SignIn>` does this for you. With the JS SDK on its own,
`signIn()` resolves to `{ status: "mfaEnrollmentRequired", mfaToken }`. Then
call `beginMfaEnrollment(mfaToken)` and `completeMfaEnrollment(mfaToken,
factorId, code)`, or `enrollPasskeyForSignIn(mfaToken)` for a passkey.
Both return `{ recoveryCodes, finish }`: show the codes, then call
`finish()` to enter the signed-in state. `<SignIn>` offers both. Social and SAML
sign-ins come back with `og_action=mfa_enroll`, which `<SignIn>` picks up.

## Existing sessions

A policy that starts to apply takes effect at once: turning on an app's
setting, or `requires_mfa` on a role or organization, or granting such a
role or membership, revokes the affected sessions that weren't two-step
verified. Strict-mode SDK verifiers refuse their tokens within seconds;
elsewhere access tokens already issued live out their lifetime, at most
`access_ttl`. The user signs in again and verifies, or enrolls. Each
enforcement is audited as `mfa.policy_enforced`. As a backstop, a refresh
of such a session also fails with `401 mfa_required`.

Setting up a second factor from the account page (an authenticator app or
a passkey) makes the current session two-step verified.

Support sessions started by an operator (impersonation) are not affected.

## Third-party apps (OIDC provider)

The policy of a relying party (an `oidc` app) also applies. When it requires
two-step verification and the user's portal session was not verified, the
authorization request reports `mfa_required: true`. Approving fails with
`403 mfa_required`. `<OAuthConsent>` (and the hosted pages) let the user
set up an authenticator app right there; the portal session then counts as
two-step verified and the sign-in continues. A custom portal can do the
same with `POST /v1/me/mfa/totp` and its confirm step, or a passkey
registration, then ask for the request again.
