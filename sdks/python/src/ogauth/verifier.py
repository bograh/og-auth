"""Local verification of Og-Auth access tokens.

Tokens are EdDSA- or ES256-signed JWTs with ``typ: at+jwt``. The verifier
fetches the issuer's JWKS, caches it, and refetches when it meets an unknown
key ID (at most once a minute). In strict mode it also holds the server's
revocation stream, so a revoked session is refused within a second or so.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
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


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _b64(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


_PublicKey = Ed25519PublicKey | ec.EllipticCurvePublicKey


def _public_key(jwk: Mapping[str, Any]) -> _PublicKey | None:
    if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
        return Ed25519PublicKey.from_public_bytes(_b64(jwk["x"]))
    if jwk.get("kty") == "EC" and jwk.get("crv") == "P-256":
        nums = ec.EllipticCurvePublicNumbers(
            int.from_bytes(_b64(jwk["x"]), "big"), int.from_bytes(_b64(jwk["y"]), "big"), ec.SECP256R1()
        )
        return nums.public_key()
    return None


#: How long the revocation stream may stay silent (the server pings every
#: 15 s) before it is treated as broken.
_STREAM_IDLE = 45.0


class _Revocations:
    """Revocation state: a snapshot, then events from the stream.

    Revoked sessions are kept for an access token's lifetime after their
    revocation (no older token can still be valid), then pruned.
    """

    def __init__(self, clock: Callable[[], float]) -> None:
        self._clock = clock
        self.sessions: dict[str, float] = {}  # sid -> keep until
        self.users: dict[str, float] = {}  # user id -> tokens valid after
        self.global_valid_after = 0.0
        self.revoked_keys: set[str] = set()
        self.synced_at = 0.0
        self.as_of = ""
        self.last_event_id = ""
        self.retention = 3600.0

    def load(self, body: Mapping[str, Any]) -> None:
        if body.get("access_token_ttl"):
            self.retention = float(body["access_token_ttl"])
        self.as_of = str(body.get("as_of") or "")
        for s in body.get("sessions") or []:
            self.apply("session_revoked", s)
        for u in body.get("users") or []:
            self.apply("user_revoked", u)
        if body.get("global_valid_after"):
            self.apply("global_revoked", {"valid_after": body["global_valid_after"]})
        for kid in body.get("revoked_keys") or []:
            self.apply("key_revoked", {"kid": kid})
        self.synced_at = self._clock()

    def apply(self, event: str, d: Mapping[str, Any]) -> None:
        try:
            if event == "session_revoked" and d.get("sid"):
                at = _timestamp(d["revoked_at"]) if d.get("revoked_at") else self._clock()
                self.sessions[d["sid"]] = max(at, self._clock()) + self.retention
            elif event == "user_revoked" and d.get("user_id"):
                after = _timestamp(d["tokens_valid_after"])
                self.users[d["user_id"]] = max(after, self.users.get(d["user_id"], 0.0))
            elif event == "global_revoked" and d.get("valid_after"):
                self.global_valid_after = max(self.global_valid_after, _timestamp(d["valid_after"]))
            elif event == "key_revoked" and d.get("kid"):
                self.revoked_keys.add(d["kid"])
        except (KeyError, TypeError, ValueError):
            pass  # a malformed event changes nothing

    def prune(self) -> None:
        now = self._clock()
        self.sessions = {k: v for k, v in self.sessions.items() if v > now}
        self.users = {k: v for k, v in self.users.items() if v + self.retention > now}

    def since_param(self) -> dict[str, str]:
        # A little overlap, so nothing revoked while we reconnected is missed.
        return {"since": _iso(_timestamp(self.as_of) - 5)} if self.as_of else {}


class _SSE:
    """Parses a server-sent event stream, one line at a time."""

    def __init__(self) -> None:
        self._id = self._event = self._data = ""

    def feed(self, line: str) -> tuple[str, str, str] | None:
        line = line.rstrip("\r")
        if line == "":
            out = (self._id, self._event, self._data) if self._event else None
            self._id = self._event = self._data = ""
            return out
        if line.startswith("id:"):
            self._id = line[3:].strip()
        elif line.startswith("event:"):
            self._event = line[6:].strip()
        elif line.startswith("data:"):
            self._data = line[5:].strip()
        return None


class _Core:
    """Token checks shared by Verifier and AsyncVerifier. No I/O."""

    def __init__(
        self,
        issuer: str,
        audience: str,
        *,
        strict: bool,
        api_key: str | None,
        leeway: float,
        poll_interval: float,
        max_staleness: float,
        fail_open: bool,
        accept_machine_tokens: bool,
        clock: Callable[[], float],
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
        self._clock = clock
        self._keys: dict[str, _PublicKey] = {}
        self._keys_fetched = 0.0
        # Guards keys and revocation state. Never held across I/O, so it is
        # safe in async code too.
        self._lock = threading.Lock()
        self._rev = _Revocations(clock)

    def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._api_key}"}

    def _install_keys(self, body: Mapping[str, Any]) -> None:
        keys: dict[str, _PublicKey] = {}
        for jwk in body.get("keys", []):
            key = _public_key(jwk)
            if key is not None and jwk.get("kid"):
                keys[jwk["kid"]] = key
        with self._lock:
            self._keys = keys
            self._keys_fetched = self._clock()

    def _cached_key(self, kid: str) -> tuple[_PublicKey | None, bool]:
        """The key for kid, and whether to refetch the JWKS first."""
        now = self._clock()
        with self._lock:
            key = self._keys.get(kid)
            stale = now - self._keys_fetched > 300
            may_refetch = now - self._keys_fetched > 60
        return key, (key is None and may_refetch) or stale

    def _key_after_fetch(self, kid: str, key: _PublicKey | None, failed: bool) -> _PublicKey | None:
        if failed and key is None:
            raise OgAuthError(503, "jwks_unavailable", "Signing keys could not be fetched.")
        with self._lock:
            return self._keys.get(kid, key)

    def _load_revocations(self, body: Mapping[str, Any]) -> None:
        with self._lock:
            self._rev.load(body)

    def _apply_event(self, event: str, data: str) -> None:
        try:
            d = json.loads(data)
        except ValueError:
            return
        if isinstance(d, dict):
            with self._lock:
                self._rev.apply(event, d)
                self._rev.synced_at = self._clock()

    def _touch(self) -> None:
        with self._lock:
            self._rev.synced_at = self._clock()

    def _prune(self) -> None:
        with self._lock:
            self._rev.prune()

    @staticmethod
    def _parse(token: str) -> tuple[str, str, dict[str, Any], bytes, bytes]:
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
        return kid, alg, payload, sig, f"{parts[0]}.{parts[1]}".encode()

    def _finish(
        self, kid: str, alg: str, key: _PublicKey | None, payload: dict[str, Any], sig: bytes, signed: bytes
    ) -> Claims:
        if key is None:
            raise invalid_token()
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
        with self._lock:
            key_revoked = kid in self._rev.revoked_keys
        if key_revoked:
            raise invalid_token("The signing key has been revoked.")
        if self.strict:
            self._check_revocation(claims)
        return claims

    def _check_revocation(self, c: Claims) -> None:
        with self._lock:
            rev = self._rev
            stale = self._clock() - rev.synced_at > self.max_staleness
            revoked = (
                c.session_id in rev.sessions
                or c.issued_at < rev.users.get(c.subject, 0.0)
                or c.issued_at < rev.global_valid_after
            )
        if revoked:
            raise invalid_token("The session has been revoked.")
        if stale and not self.fail_open:
            raise OgAuthError(
                503, "revocation_unavailable", "Revocation status is unavailable. Try again shortly.", retry_after="5"
            )

    @staticmethod
    def _bearer(authorization: str | None) -> str:
        scheme, _, token = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise OgAuthError(
                401, "unauthenticated", "Send an access token in the Authorization header.", challenge="Bearer"
            )
        return token.strip()


class Verifier(_Core):
    """Verifies access tokens for one issuer and audience (your app ID).

    With ``strict=True`` (and an API key holding ``revocations:read``), a
    background thread holds the server's revocation stream, so a revoked
    session is refused within a second or so. While the stream is down it
    polls the snapshot every ``poll_interval`` seconds. If it hears nothing
    for ``max_staleness`` seconds, tokens are refused with
    ``revocation_unavailable`` (503) unless ``fail_open``.

    Machine tokens (client credentials) are refused unless
    ``accept_machine_tokens``, so an API for users never mistakes a service
    for a user.

    For asyncio frameworks, use :class:`AsyncVerifier`.
    """

    def __init__(
        self,
        issuer: str,
        audience: str,
        *,
        strict: bool = False,
        api_key: str | None = None,
        leeway: float = 5.0,
        poll_interval: float = 15.0,
        max_staleness: float = 60.0,
        fail_open: bool = False,
        accept_machine_tokens: bool = False,
        http: httpx.Client | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        super().__init__(
            issuer,
            audience,
            strict=strict,
            api_key=api_key,
            leeway=leeway,
            poll_interval=poll_interval,
            max_staleness=max_staleness,
            fail_open=fail_open,
            accept_machine_tokens=accept_machine_tokens,
            clock=clock,
        )
        self._http = http or httpx.Client(timeout=10.0)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        if strict:
            self.refresh_revocations()
            self._thread = threading.Thread(target=self._run, name="ogauth-revocations", daemon=True)
            self._thread.start()

    def close(self) -> None:
        """Stops the revocation stream."""
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)

    # --- keys -----------------------------------------------------------

    def _fetch_keys(self) -> None:
        res = self._http.get(self.issuer + "/.well-known/jwks.json")
        res.raise_for_status()
        self._install_keys(res.json())

    def _key(self, kid: str) -> _PublicKey | None:
        key, fetch = self._cached_key(kid)
        failed = False
        if fetch:
            try:
                self._fetch_keys()
            except httpx.HTTPError:
                failed = True
        return self._key_after_fetch(kid, key, failed)

    # --- revocations ----------------------------------------------------

    def refresh_revocations(self) -> None:
        """Fetches the revocation snapshot now."""
        res = self._http.get(
            self.issuer + "/v1/revocations", headers=self._auth_headers(), params=self._rev.since_param()
        )
        if res.status_code in (401, 403):
            raise ValueError("og-auth: the API key was refused; it needs the revocations:read scope")
        res.raise_for_status()
        self._load_revocations(res.json())

    def _stream(self) -> None:
        headers = {**self._auth_headers(), "Accept": "text/event-stream"}
        if self._rev.last_event_id:
            headers["Last-Event-ID"] = self._rev.last_event_id
        timeout = httpx.Timeout(10.0, read=_STREAM_IDLE)
        with self._http.stream("GET", self.issuer + "/v1/revocations/stream", headers=headers, timeout=timeout) as res:
            res.raise_for_status()
            self._touch()
            parser = _SSE()
            for line in res.iter_lines():
                if self._stop.is_set():
                    return
                self._touch()
                ev = parser.feed(line)
                if ev:
                    self._apply_event(ev[1], ev[2])
                    if ev[0]:
                        self._rev.last_event_id = ev[0]

    def _run(self) -> None:
        backoff = 1.0
        while not self._stop.is_set():
            started = self._clock()
            # A broken stream falls back to polling; staleness decides.
            with contextlib.suppress(Exception):
                self._stream()
            if self._clock() - started > 60:
                backoff = 1.0
            with contextlib.suppress(Exception):
                self.refresh_revocations()
            self._prune()
            self._stop.wait(min(backoff, self.poll_interval))
            backoff = min(backoff * 2, self.poll_interval)

    # --- verification ---------------------------------------------------

    def verify(self, token: str) -> Claims:
        """Verifies token and returns its claims, or raises OgAuthError."""
        kid, alg, payload, sig, signed = self._parse(token)
        return self._finish(kid, alg, self._key(kid), payload, sig, signed)

    def authenticate(self, authorization: str | None) -> Claims:
        """Verifies an Authorization header value (``Bearer <token>``)."""
        return self.verify(self._bearer(authorization))


class AsyncVerifier(_Core):
    """:class:`Verifier` for asyncio applications (FastAPI, Starlette, ...).

    Create it with ``await AsyncVerifier.create(...)`` inside the running
    event loop (for example in a lifespan handler) and close it with
    ``await verifier.aclose()``. In strict mode a task holds the revocation
    stream. Verification itself makes no network calls except to fetch an
    unknown signing key.
    """

    def __init__(
        self,
        issuer: str,
        audience: str,
        *,
        strict: bool = False,
        api_key: str | None = None,
        leeway: float = 5.0,
        poll_interval: float = 15.0,
        max_staleness: float = 60.0,
        fail_open: bool = False,
        accept_machine_tokens: bool = False,
        http: httpx.AsyncClient | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        super().__init__(
            issuer,
            audience,
            strict=strict,
            api_key=api_key,
            leeway=leeway,
            poll_interval=poll_interval,
            max_staleness=max_staleness,
            fail_open=fail_open,
            accept_machine_tokens=accept_machine_tokens,
            clock=clock,
        )
        self._http = http or httpx.AsyncClient(timeout=10.0)
        self._task: asyncio.Task[None] | None = None
        self._closed = asyncio.Event()

    @classmethod
    async def create(cls, issuer: str, audience: str, **kwargs: Any) -> AsyncVerifier:
        """Creates a verifier, loads its keys and, in strict mode, starts the stream."""
        v = cls(issuer, audience, **kwargs)
        await v.start()
        return v

    async def start(self) -> None:
        with contextlib.suppress(httpx.HTTPError):  # fetched again on first use
            await self._fetch_keys()
        if self.strict:
            await self.refresh_revocations()
            self._task = asyncio.create_task(self._run(), name="ogauth-revocations")

    async def aclose(self) -> None:
        """Stops the revocation stream."""
        self._closed.set()
        if self._task:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task

    async def __aenter__(self) -> AsyncVerifier:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    async def _fetch_keys(self) -> None:
        res = await self._http.get(self.issuer + "/.well-known/jwks.json")
        res.raise_for_status()
        self._install_keys(res.json())

    async def _key(self, kid: str) -> _PublicKey | None:
        key, fetch = self._cached_key(kid)
        failed = False
        if fetch:
            try:
                await self._fetch_keys()
            except httpx.HTTPError:
                failed = True
        return self._key_after_fetch(kid, key, failed)

    async def refresh_revocations(self) -> None:
        """Fetches the revocation snapshot now."""
        res = await self._http.get(
            self.issuer + "/v1/revocations", headers=self._auth_headers(), params=self._rev.since_param()
        )
        if res.status_code in (401, 403):
            raise ValueError("og-auth: the API key was refused; it needs the revocations:read scope")
        res.raise_for_status()
        self._load_revocations(res.json())

    async def _stream(self) -> None:
        headers = {**self._auth_headers(), "Accept": "text/event-stream"}
        if self._rev.last_event_id:
            headers["Last-Event-ID"] = self._rev.last_event_id
        timeout = httpx.Timeout(10.0, read=_STREAM_IDLE)
        async with self._http.stream(
            "GET", self.issuer + "/v1/revocations/stream", headers=headers, timeout=timeout
        ) as res:
            res.raise_for_status()
            self._touch()
            parser = _SSE()
            async for line in res.aiter_lines():
                self._touch()
                ev = parser.feed(line)
                if ev:
                    self._apply_event(ev[1], ev[2])
                    if ev[0]:
                        self._rev.last_event_id = ev[0]

    async def _run(self) -> None:
        backoff = 1.0
        while not self._closed.is_set():
            started = self._clock()
            try:
                await self._stream()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: S110 # fall back to polling; staleness decides
                pass
            if self._clock() - started > 60:
                backoff = 1.0
            try:
                await self.refresh_revocations()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: S110
                pass
            self._prune()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._closed.wait(), timeout=min(backoff, self.poll_interval))
            backoff = min(backoff * 2, self.poll_interval)

    async def verify(self, token: str) -> Claims:
        """Verifies token and returns its claims, or raises OgAuthError."""
        kid, alg, payload, sig, signed = self._parse(token)
        return self._finish(kid, alg, await self._key(kid), payload, sig, signed)

    async def authenticate(self, authorization: str | None) -> Claims:
        """Verifies an Authorization header value (``Bearer <token>``)."""
        return await self.verify(self._bearer(authorization))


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
