"""Webhook (and hook) signature verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any


class WebhookError(Exception):
    """The webhook's signature or timestamp is not acceptable."""


def verify_webhook(
    secret: str, signature_header: str | None, body: bytes, *, tolerance: int = 300, now: float | None = None
) -> dict[str, Any]:
    """Checks ``Og-Auth-Signature`` over the raw body and returns the event.

    Pass the body exactly as received, before any JSON parsing. Deliveries
    older than ``tolerance`` seconds are refused (replay protection).
    """
    ts, sigs = "", []
    for part in (signature_header or "").split(","):
        key, _, value = part.strip().partition("=")
        if key == "t":
            ts = value
        elif key == "v1":
            sigs.append(value)
    if not ts.isdigit() or not sigs:
        raise WebhookError("missing or malformed Og-Auth-Signature")
    if abs((now if now is not None else time.time()) - int(ts)) > tolerance:
        raise WebhookError("timestamp outside the tolerance")
    expected = hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    if not any(hmac.compare_digest(expected, s) for s in sigs):
        raise WebhookError("signature does not match")
    event = json.loads(body)
    if not isinstance(event, dict):
        raise WebhookError("body is not a JSON object")
    return event
