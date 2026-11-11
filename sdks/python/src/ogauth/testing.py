"""Mint tokens for your own tests, as Og-Auth would.

issuer = FakeIssuer()
verifier = issuer.verifier(audience="app-1")
token = issuer.token(sub="user-1", aud="app-1", roles=["admin"])
"""

from __future__ import annotations

import base64
import json
import time
import uuid
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .verifier import AsyncVerifier, Verifier


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class FakeIssuer:
    """An in-memory issuer: a signing key, a JWKS endpoint, a token minter."""

    def __init__(self, issuer: str = "https://auth.test") -> None:
        self.issuer = issuer
        self.kid = "test-key"
        self._key = Ed25519PrivateKey.generate()
        self.revocations: dict[str, Any] = {"sessions": [], "users": [], "revoked_keys": []}

    def jwks(self) -> dict[str, Any]:
        raw = self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return {
            "keys": [{"kty": "OKP", "crv": "Ed25519", "x": _b64(raw), "kid": self.kid, "alg": "EdDSA", "use": "sig"}]
        }

    def transport(self) -> httpx.MockTransport:
        """Serves the JWKS and revocation snapshot to a Verifier.

        There is no revocation stream: verifiers fall back to polling the
        snapshot, every ``poll_interval`` seconds.
        """

        def handle(req: httpx.Request) -> httpx.Response:
            if req.url.path == "/.well-known/jwks.json":
                return httpx.Response(200, json=self.jwks())
            if req.url.path == "/v1/revocations":
                return httpx.Response(200, json=self.revocations)
            return httpx.Response(404)

        return httpx.MockTransport(handle)

    def verifier(self, audience: str, **kwargs: Any) -> Verifier:
        return Verifier(self.issuer, audience, http=httpx.Client(transport=self.transport()), **kwargs)

    async def async_verifier(self, audience: str, **kwargs: Any) -> AsyncVerifier:
        """An AsyncVerifier for this issuer; call inside a running event loop."""
        http = httpx.AsyncClient(transport=self.transport())
        return await AsyncVerifier.create(self.issuer, audience, http=http, **kwargs)

    def token(
        self,
        sub: str = "user-1",
        aud: str = "app-1",
        *,
        ttl: int = 600,
        header: dict[str, Any] | None = None,
        **claims: Any,
    ) -> str:
        now = int(time.time())
        payload: dict[str, Any] = {
            "iss": self.issuer,
            "sub": sub,
            "aud": aud,
            "sid": claims.pop("sid", "sess-1"),
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + ttl,
            "auth_time": now,
            "amr": ["pwd"],
            **claims,
        }
        h = {"alg": "EdDSA", "typ": "at+jwt", "kid": self.kid, **(header or {})}
        signing_input = _b64(json.dumps(h).encode()) + "." + _b64(json.dumps(payload).encode())
        return signing_input + "." + _b64(self._key.sign(signing_input.encode()))
