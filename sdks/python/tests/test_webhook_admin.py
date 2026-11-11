import hashlib
import hmac
import json
import time

import httpx
import pytest

from ogauth import AdminClient, AdminError, WebhookError, verify_webhook


def sign(secret: str, body: bytes, ts: int) -> str:
    return f"t={ts},v1=" + hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()


def test_webhooks() -> None:
    body = json.dumps({"id": "evt-1", "type": "user.created"}).encode()
    now = int(time.time())
    assert verify_webhook("whsec_x", sign("whsec_x", body, now), body)["type"] == "user.created"
    with pytest.raises(WebhookError):
        verify_webhook("whsec_x", sign("whsec_other", body, now), body)
    with pytest.raises(WebhookError):
        verify_webhook("whsec_x", sign("whsec_x", body, now - 600), body)
    with pytest.raises(WebhookError):
        verify_webhook("whsec_x", sign("whsec_x", body, now), body + b" ")
    with pytest.raises(WebhookError):
        verify_webhook("whsec_x", None, body)


def test_admin_client_retries_with_one_idempotency_key() -> None:
    seen: list[httpx.Request] = []

    def handle(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        if req.method == "POST" and len(seen) < 3:
            return httpx.Response(503)
        if req.method == "PATCH":
            return httpx.Response(
                422,
                json={
                    "code": "validation_failed",
                    "detail": "Some fields are invalid.",
                    "errors": [{"field": "email", "message": "Enter a valid email address."}],
                },
            )
        return httpx.Response(201, json={"id": "u-1"})

    c = AdminClient(
        "https://auth.test", "ogk_x", backoff=0.001, http=httpx.Client(transport=httpx.MockTransport(handle))
    )
    assert c.create_user("ama@example.com")["id"] == "u-1"
    keys = {r.headers["Idempotency-Key"] for r in seen}
    assert len(seen) == 3 and len(keys) == 1
    with pytest.raises(AdminError) as exc:
        c.update_user("u-1", email="bad")
    assert exc.value.status == 422 and exc.value.fields == {"email": "Enter a valid email address."}
    assert sum(1 for r in seen if r.method == "PATCH") == 1  # 4xx is not retried
    c.for_project("acme").get_user("u-1")
    assert seen[-1].headers["Og-Auth-Project"] == "acme"
    assert "Og-Auth-Project" not in seen[0].headers
