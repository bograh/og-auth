"""Local verification of Og-Auth access tokens.

Tokens are EdDSA- or ES256-signed JWTs with ``typ: at+jwt``. The verifier
fetches the issuer's JWKS, caches it, and refetches when it meets an unknown
key ID (at most once a minute). In strict mode it also keeps a revocation
snapshot fresh, so a revoked session is refused within seconds.
"""

from __future__ import annotations

import base64
import json
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from http import HTTPStatus
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

_ALGS = ("EdDSA", "ES256")
_TYP = "at+jwt"
_STANDARD = frozenset(
    {
        "iss",
        "sub",
        "aud",
        "exp",
        "nbf",
        "iat",
        "jti",
        "sid",
        "auth_time",
        "amr",
        "acr",
        "org_id",
        "roles",
        "perms",
        "act",
        "pid",
        "scope",
        "client_id",
    }
)


class OgAuthError(Exception):
    """A request that failed authentication; carries what to answer with."""

    def __init__(self, status: int, code: str, detail: str, *, challenge: str = "", retry_after: str = "") -> None:
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail
        self.challenge = challenge
        self.retry_after = retry_after

    def problem(self) -> dict[str, Any]:
        """RFC 9457 problem details for the response body."""
        return {
            "type": f"https://og-auth.dev/problems/{self.code}",
            "title": HTTPStatus(self.status).phrase,
            "status": self.status,
            "code": self.code,
            "detail": self.detail,
        }


def invalid_token(detail: str = "The access token is invalid, expired or revoked.") -> OgAuthError:
    return OgAuthError(401, "invalid_token", detail, challenge='Bearer error="invalid_token"')


@dataclass(frozen=True)
class Claims:
    """A verified access token."""

    subject: str
    audience: str
    session_id: str
    token_id: str
    issued_at: int
    expires_at: int
    auth_time: int
    amr: tuple[str, ...]
    acr: str = ""
    roles: tuple[str, ...] = ()
    permissions: tuple[str, ...] = ()
    org_id: str = ""
    actor_id: str = ""
    project_id: str = ""
    scope: str = ""
    #: Set on machine tokens (client credentials): the machine app's ID.
    client_id: str = ""
    #: Claims added by the project's pre_token hook.
    custom: Mapping[str, Any] = field(default_factory=dict)
    key_id: str = ""

    def has_role(self, role: str) -> bool:
        return role in self.roles

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions

    def has_mfa(self) -> bool:
        return "mfa" in self.amr

    @property
    def scopes(self) -> tuple[str, ...]:
        return tuple(self.scope.split())

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes

    @property
    def is_machine(self) -> bool:
        """A machine client's token (client credentials), not a user's."""
        return bool(self.client_id) and not self.session_id

    @property
    def impersonated(self) -> bool:
        """An operator is acting as the user (support session)."""
        return bool(self.actor_id)


def _timestamp(value: str) -> float:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def _b64(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _public_key(jwk: Mapping[str, Any]) -> Ed25519PublicKey | ec.EllipticCurvePublicKey | None:
    if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
        return Ed25519PublicKey.from_public_bytes(_b64(jwk["x"]))
    if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256":
        nums = ec.EllipticCurvePublicNumbers(
            int.from_bytes(_b64(jwk["x"]), "big"), int.from_bytes(_b64(jwk["y"]), "big"), ec.SECP256R1()
        )
        return nums.public_key()
    return None


@dataclass
class _Snapshot:
    fetched_at: float = 0.0
    sessions: set[str] = field(default_factory=set)
    users: dict[str, float] = field(default_factory=dict)
    global_valid_after: float = 0.0
    revoked_keys: set[str] = field(default_factory=set)


class Verifier:
    """Verifies access tokens for one issuer and audience (your app ID).

    With ``strict=True`` (and an API key holding ``revocations:read``), a
    background thread polls the revocation snapshot every ``poll_interval``
    seconds. If it cannot refresh for ``max_staleness`` seconds, tokens are
    refused with ``revocation_unavailable`` (503) unless ``fail_open``.

    Machine tokens (client credentials) are refused unless
    ``accept_machine_tokens``, so an API for users never mistakes a service
    for a user.
    """

    def __init__(
        self,
        issuer: str,
        audience: str,
        *,
        strict: bool = False,
        api_key: str | None = None,
        leeway: float = 5.0,
        poll_interval: float = 2.0,
        max_staleness: float = 30.0,
        fail_open: bool = False,
        accept_machine_tokens: bool = False,
        http: httpx.Client | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not issuer.startswith(("https://", "http://")):
            raise ValueError("og-auth: issuer must be the http(s) URL of your Og-Auth server")
        if not audience:
            raise ValueError("og-auth: audience (your app ID) is required")
        if strict and not api_key:
            raise ValueError("og-auth: strict mode needs an API key with the revocations:read scope")
        self.issuer = issuer.rstrip("/")
        self.audience = audience
        self.strict = strict
        self.leeway = leeway
        self.poll_interval = poll_interval
        self.max_staleness = max_staleness
        self.fail_open = fail_open
        self.accept_machine_tokens = accept_machine_tokens
        self._api_key = api_key
        self._http = http or httpx.Client(timeout=10.0)
        self._clock = clock
        self._keys: dict[str, Ed25519PublicKey | ec.EllipticCurvePublicKey] = {}
        self._keys_fetched = 0.0
        self._lock = threading.Lock()
        self._snap = _Snapshot()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        if strict:
            self.refresh_revocations()
            self._thread = threading.Thread(target=self._poll, name="ogauth-revocations", daemon=True)
            self._thread.start()

    def close(self) -> None:
        """Stops the revocation poller."""
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    # --- keys -----------------------------------------------------------

    def _fetch_keys(self) -> None:
        res = self._http.get(self.issuer + "/.well-known/jwks.json")
        res.raise_for_status()
        keys: dict[str, Ed25519PublicKey | ec.EllipticCurvePublicKey] = {}
        for jwk in res.json().get("keys", []):
            key = _public_key(jwk)
            if key is not None and jwk.get("kid"):
                keys[jwk["kid"]] = key
        with self._lock:
            self._keys = keys
            self._keys_fetched = self._clock()

    def _key(self, kid: str) -> Ed25519PublicKey | ec.EllipticCurvePublicKey | None:
        now = self._clock()
        with self._lock:
            key = self._keys.get(kid)
            stale = now - self._keys_fetched > 300
            may_refetch = now - self._keys_fetched > 60
        if (key is None and may_refetch) or stale:
            try:
                self._fetch_keys()
            except httpx.HTTPError:
                if key is None:
                    raise OgAuthError(503, "jwks_unavailable", "Signing keys could not be fetched.") from None
            with self._lock:
                key = self._keys.get(kid)
        return key

    # --- revocations ----------------------------------------------------

    def refresh_revocations(self) -> None:
        """Fetches the revocation snapshot now."""
        res = self._http.get(self.issuer + "/v1/revocations", headers={"Authorization": f"Bearer {self._api_key}"})
        res.raise_for_status()
        body = res.json()
        snap = _Snapshot(
            fetched_at=self._clock(),
            sessions={s["sid"] for s in body.get("sessions", [])},
            users={u["user_id"]: _timestamp(u["tokens_valid_after"]) for u in body.get("users", [])},
            global_valid_after=_timestamp(body["global_valid_after"]) if body.get("global_valid_after") else 0.0,
            revoked_keys=set(body.get("revoked_keys") or []),
        )
        with self._lock:
            self._snap = snap

    def _poll(self) -> None:
        while not self._stop.wait(self.poll_interval):
            try:
                self.refresh_revocations()
            except Exception:  # noqa: S112 # keep polling; staleness decides
                continue

    def _check_revocation(self, c: Claims) -> None:
        with self._lock:
            snap = self._snap
        if self._clock() - snap.fetched_at > self.max_staleness:
            if self.fail_open:
                return
            raise OgAuthError(
                503, "revocation_unavailable", "Revocation status is unavailable. Try again shortly.", retry_after="5"
            )
        if (
            c.session_id in snap.sessions
            or c.key_id in snap.revoked_keys
            or c.issued_at < snap.users.get(c.subject, 0.0)
            or c.issued_at < snap.global_valid_after
        ):
            raise invalid_token("The session has been revoked.")

    # --- verification ---------------------------------------------------

    def verify(self, token: str) -> Claims:
        """Verifies token and returns its claims, or raises OgAuthError."""
        parts = token.split(".")
        if len(parts) != 3 or len(token) > 16384:
            raise invalid_token()
        try:
            header = json.loads(_b64(parts[0]))
            payload = json.loads(_b64(parts[1]))
            sig = _b64(parts[2])
        except ValueError:
            raise invalid_token() from None
        if not isinstance(header, dict) or not isinstance(payload, dict):
            raise invalid_token()
        alg, kid = header.get("alg"), header.get("kid")
        if alg not in _ALGS or header.get("typ") != _TYP or not isinstance(kid, str) or not kid:
            raise invalid_token()
        key = self._key(kid)
        if key is None:
            raise invalid_token()
        signed = f"{parts[0]}.{parts[1]}".encode()
        try:
            if alg == "EdDSA" and isinstance(key, Ed25519PublicKey):
                key.verify(sig, signed)
            elif alg == "ES256" and isinstance(key, ec.EllipticCurvePublicKey) and len(sig) == 64:
                der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
                key.verify(der, signed, ec.ECDSA(hashes.SHA256()))
            else:
                raise invalid_token()
        except InvalidSignature:
            raise invalid_token() from None

        aud = payload.get("aud")
        if isinstance(aud, list):
            aud = aud[0] if len(aud) == 1 else None
        now = self._clock()
        exp, iat = payload.get("exp"), payload.get("iat")
        if (
            payload.get("iss") != self.issuer
            or aud != self.audience
            or not payload.get("sub")
            or not isinstance(exp, int | float)
            or not isinstance(iat, int | float)
        ):
            raise invalid_token()
        if now >= exp + self.leeway or iat > now + self.leeway + 2:
            raise invalid_token()
        # A user's token has a session; a machine token has a client and no
        # session. Anything else, or a machine token not asked for, is refused.
        sid, client_id = payload.get("sid") or "", payload.get("client_id") or ""
        if not isinstance(sid, str) or not isinstance(client_id, str):
            raise invalid_token()
        user_token = bool(sid) and not client_id
        machine_token = not sid and bool(client_id) and client_id == payload["sub"] and self.accept_machine_tokens
        if not user_token and not machine_token:
            raise invalid_token()
        act = payload.get("act") if isinstance(payload.get("act"), dict) else {}
        claims = Claims(
            subject=payload["sub"],
            audience=aud,
            session_id=sid,
            client_id=client_id,
            token_id=payload.get("jti", ""),
            issued_at=int(iat),
            expires_at=int(exp),
            auth_time=int(payload.get("auth_time", 0)),
            amr=tuple(payload.get("amr") or ()),
            acr=payload.get("acr", ""),
            roles=tuple(payload.get("roles") or ()),
            permissions=tuple(payload.get("perms") or ()),
            org_id=payload.get("org_id", ""),
            actor_id=(act or {}).get("sub", ""),
            project_id=payload.get("pid", ""),
            scope=payload.get("scope", ""),
            custom={k: v for k, v in payload.items() if k not in _STANDARD},
            key_id=kid,
        )
        if self.strict:
            self._check_revocation(claims)
        return claims

    def authenticate(self, authorization: str | None) -> Claims:
        """Verifies an Authorization header value (``Bearer <token>``)."""
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise OgAuthError(
                401, "unauthenticated", "Send an access token in the Authorization header.", challenge="Bearer"
            )
        return self.verify(token.strip())


Check = Callable[[Claims], "OgAuthError | None"]


def require_role(role: str) -> Check:
    return lambda c: (
        None
        if c.has_role(role)
        else OgAuthError(403, "insufficient_role", "You don't have the role this action needs.")
    )


def require_permission(permission: str) -> Check:
    return lambda c: (
        None
        if c.has_permission(permission)
        else OgAuthError(403, "insufficient_permission", "You don't have permission to do this.")
    )


def require_scope(scope: str) -> Check:
    """The token was granted scope, typically a machine token."""
    return lambda c: (
        None
        if c.has_scope(scope)
        else OgAuthError(403, "insufficient_scope", "The token was not granted the scope this action needs.")
    )


def require_mfa() -> Check:
    return lambda c: (
        None if c.has_mfa() else OgAuthError(403, "mfa_required", "Sign in with two-step verification to do this.")
    )


def require_recent_auth(max_age_seconds: int, clock: Callable[[], float] = time.time) -> Check:
    """Step-up: the session must have authenticated within max_age_seconds."""
    return lambda c: (
        None
        if clock() - c.auth_time <= max_age_seconds
        else OgAuthError(403, "reauthentication_required", "Sign in again to confirm this action.")
    )
