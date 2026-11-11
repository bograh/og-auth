"""Og-Auth for Python: verify access tokens, call the Admin API, verify webhooks.

from ogauth import Verifier
verifier = Verifier("https://auth.example.com", audience="<app id>")
claims = verifier.verify(token)
"""

from .admin import AdminClient, AdminError
from .verifier import (
    AsyncVerifier,
    Check,
    Claims,
    OgAuthError,
    Verifier,
    require_mfa,
    require_permission,
    require_recent_auth,
    require_role,
    require_scope,
)
from .webhook import WebhookError, verify_webhook

__all__ = [
    "AdminClient",
    "AdminError",
    "AsyncVerifier",
    "Check",
    "Claims",
    "OgAuthError",
    "Verifier",
    "WebhookError",
    "require_mfa",
    "require_permission",
    "require_recent_auth",
    "require_role",
    "require_scope",
    "verify_webhook",
]
