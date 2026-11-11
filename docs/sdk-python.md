# Python SDK

```sh
pip install "og-auth[fastapi]"   # or [django], or plain og-auth
```

Python 3.11+. Depends on `cryptography` and `httpx` only.

## Verify tokens

```python
from ogauth import Verifier

verifier = Verifier("https://auth.example.com", audience="<your app ID>")
claims = verifier.verify(token)          # raises OgAuthError
claims.subject, claims.roles, claims.has_mfa(), claims.custom.get("tenant")
```

Verification is local: the JWKS is fetched once and cached, and refetched
when a new key appears (at most once a minute, plus every 5 minutes).

For tokens to stop working within seconds of revocation, use strict mode:

```python
verifier = Verifier(issuer, audience, strict=True, api_key=os.environ["OGAUTH_API_KEY"])  # revocations:read
```

- **Polling.** A background thread polls the revocation snapshot every
  2 seconds (`poll_interval`). It honours revoked sessions, sign-out-
  everywhere, the kill switch, and revoked signing keys.
- **Losing contact.** If it can't refresh for 30 seconds
  (`max_staleness`), tokens are refused with `503 revocation_unavailable`.
  Pass `fail_open=True` to accept them instead.

## FastAPI

```python
from fastapi import Depends
from ogauth import Claims, require_role
from ogauth.fastapi import Authenticated

auth = Authenticated(verifier)

@app.get("/me")
def me(claims: Claims = Depends(auth)): ...

@app.delete("/users/{id}")
def remove(claims: Claims = Depends(Authenticated(verifier, require_role("admin")))): ...
```

Failures are `HTTPException`s with RFC 9457 details and a
`WWW-Authenticate` header.

## Django

```python
# settings.py
OGAUTH = {"ISSUER": "https://auth.example.com", "AUDIENCE": "<app ID>"}  # optional: STRICT, API_KEY
MIDDLEWARE = [..., "ogauth.django.OgAuthMiddleware"]

# views.py
from ogauth.django import login_required, role_required, permission_required

@login_required
def me(request):
    return JsonResponse({"user": request.ogauth.subject})
```

## Checks

`require_role`, `require_permission`, `require_mfa` and
`require_recent_auth(seconds)` (step-up) work with both frameworks, and
with `verifier.authenticate(header)` directly.

## Admin API

```python
from ogauth import AdminClient

admin = AdminClient("https://auth.example.com", os.environ["OGAUTH_API_KEY"])
user = admin.create_user("ama@example.com", email_verified=True)
admin.revoke_all_sessions(user["id"])
admin.for_project("acme").list_users(q="kofi@")   # projects:manage keys
```

Network errors, 429 and 5xx are retried. A POST keeps one
Idempotency-Key across all its retries.

## Webhooks

```python
from ogauth import verify_webhook
event = verify_webhook(os.environ["OGAUTH_WEBHOOK_SECRET"], request.headers["Og-Auth-Signature"], raw_body)
```

## Testing your code

`ogauth.testing.FakeIssuer` mints tokens the way Og-Auth does, and serves a
JWKS to a `Verifier`:

```python
issuer = FakeIssuer()
verifier = issuer.verifier("app-1")
token = issuer.token(sub="user-1", roles=["admin"])
```

## Machine tokens

To accept client credentials tokens from services, turn on `accept_machine_tokens` and check scopes (`require_scope`, `Claims.has_scope`). See [machine-to-machine.md](machine-to-machine.md).
