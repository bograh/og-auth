# Hooks

Hooks let your server take part in sign-up and token issuance. Og-Auth
POSTs signed JSON to your endpoint and waits for the answer.

| Hook | Called | Your answer |
|---|---|---|
| `pre_sign_up` | Before a self-service account is created: password sign-up, magic link, social and single sign-on. Not for accounts admins create, import or provision with SCIM. | `{"allow": true, "public_metadata": {...}}` or `{"allow": false, "reason": "Only invited testers can sign up."}` |
| `pre_token` | Before every access token: sign-in and refresh | `{"claims": {"tenant": "t-42"}}` |

Configure a hook in the Admin API, with scope `webhooks:write`:

```sh
curl -X PUT https://auth.example.com/v1/admin/hooks/pre_token \
  -H "Authorization: Bearer $OGAUTH_API_KEY" \
  -d '{"url": "https://api.example.com/og-auth/pre-token", "timeout_ms": 1500, "fail_open": false}'
# → {"hook": {...}, "secret": "whsec_…"}  (the secret is shown once)
```

## Requests

```json
{"type": "pre_token", "id": "…", "app_id": "…", "session_id": "…", "org_id": null,
 "roles": ["admin"], "perms": [], "user": {"id": "…", "email": "ama@example.com",
 "email_verified": true, "public_metadata": {}}}
```

`pre_sign_up` requests carry `app_id`, `method` (password, magic_link,
google, github or saml), `email` and `ip`.

Requests are signed exactly like webhooks: `Og-Auth-Signature: t=…,v1=…`.
Verify them with the SDK helpers (`ogauth.VerifyWebhook`, `verifyWebhook`)
before trusting them.

## Failure handling

A hook has failed when it:

- times out (`timeout_ms`, 100–5000, default 2000);
- answers with something other than 2xx;
- sends back JSON that isn't the expected shape;
- tries to set a reserved claim (`sub`, `iss`, `aud`, `exp`, `roles`,
  `perms`, `org_id` and Og-Auth's other claims);
- returns more than 4 KiB of claims.

What happens next depends on `fail_open`:

| `fail_open` | When the hook fails |
|---|---|
| `false` (default) | The sign-up, sign-in or refresh is refused with `503 hook_unavailable`. |
| `true` | Og-Auth carries on without the hook: the account is created, and tokens are issued without the custom claims. |

Hooks are on the sign-in path, so keep them fast. A slow `pre_token` hook
slows every refresh.

## Reading custom claims

```go
tenant, _ := claims.Custom()["tenant"].(string)
```

```ts
const tenant = req.ogauth.custom.tenant;
```

## Session limits

These are configured per app rather than through a hook. Set
`max_sessions` (1–1000) and `session_limit_policy` on an app:

| Policy | At the limit |
|---|---|
| `evict_oldest` (default) | The oldest session is signed out to make room. |
| `deny` | The new sign-in is refused with `409 session_limit_reached`. |

Support (impersonation) sessions don't count towards the limit and are
never evicted.
