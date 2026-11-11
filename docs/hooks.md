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

### Per-app hooks

A project's hook applies to all its apps. To give one app a hook of its
own, add `?app_id=`:

```sh
curl -X PUT "https://auth.example.com/v1/admin/hooks/pre_token?app_id=$APP_ID" \
  -H "Authorization: Bearer $OGAUTH_API_KEY" \
  -d '{"url": "https://mobile-api.example.com/og-auth/pre-token"}'
```

That app then uses its own hook, and only its own: the project's hook isn't
called as well. `DELETE /v1/admin/hooks/pre_token?app_id=…` removes the
override and the app goes back to the project's hook. Each hook has its own
secret.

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

A connection error or a 5xx answer is retried once, if no more than 60% of
`timeout_ms` has passed; the retry has to finish within the same timeout.
Timeouts and other failures aren't retried.

Hooks are on the sign-in path, so keep them fast. To keep refreshes fast,
set `cache_seconds` (0–3600, `pre_token` only) and Og-Auth reuses a
session's claims for that long, as long as the request it would send (roles,
permissions, organization, user) is unchanged. A new session always calls the hook.

## Reading custom claims

```go
tenant, _ := claims.Custom()["tenant"].(string)
```

```ts
const tenant = req.ogauth.custom.tenant;
```

## Session limits

These are configured rather than done through a hook. Set
`max_sessions` (1–1000) and `session_limit_policy` on an app to limit a
user's sessions in that app, or in the project's settings
(`PUT /v1/admin/project-settings`) to limit them across all of the
project's apps. When both are set, both apply.

| Policy | At the limit |
|---|---|
| `evict_oldest` (default) | The oldest session is signed out to make room. |
| `deny` | The new sign-in is refused with `409 session_limit_reached`. |

Support (impersonation) sessions don't count towards the limit and are
never evicted.
