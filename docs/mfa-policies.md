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

The React `<SignIn>` does this for you. With the JS SDK on its own,
`signIn()` resolves to `{ status: "mfaEnrollmentRequired", mfaToken }`. Then
call `beginMfaEnrollment(mfaToken)` and `completeMfaEnrollment(mfaToken,
factorId, code)`. The second returns `{ recoveryCodes, finish }`: show the
codes, then call `finish()` to enter the signed-in state. Social and SAML
sign-ins come back with `og_action=mfa_enroll`, which `<SignIn>` picks up.

## Existing sessions

A policy that starts to apply (a new role, joining an organization, the
app's setting turned on) takes effect at the session's next refresh. A
session that was not two-step verified is revoked, and the refresh fails
with `401 mfa_required`. The user signs in again and enrolls. Access tokens
already issued live out their lifetime, at most `access_ttl`, unless your
API checks revocations (the SDK verifiers do in strict mode).

Support sessions started by an operator (impersonation) are not affected.

## Third-party apps (OIDC provider)

The policy of a relying party (an `oidc` app) also applies. When it requires
two-step verification and the user's portal session was not verified, the
authorization request reports `mfa_required: true`. Approving fails with
`403 mfa_required`, and `<OAuthConsent>` explains why. Once the user turns
two-step verification on in their account, the same request can be
approved.
