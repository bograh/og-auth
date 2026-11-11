import asyncio
import json
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from ogauth import AsyncVerifier, OgAuthError, Verifier
from ogauth.testing import FakeIssuer
from ogauth.verifier import _SSE


def test_sse_parser() -> None:
    p = _SSE()
    lines = ["id: 7", "event: session_revoked", 'data: {"sid":"s1"}', "", ": ping", "", "event: x", "data: {}", ""]
    events = [ev for line in lines if (ev := p.feed(line))]
    assert events == [("7", "session_revoked", '{"sid":"s1"}'), ("", "x", "{}")]


def _streaming(iss: FakeIssuer, events: list[tuple[str, dict[str, Any]]], seen: list[str]) -> httpx.MockTransport:
    """The fake issuer, plus a revocation stream that sends events once."""
    base = iss.transport()
    body = "".join(f"id: {i}\nevent: {e}\ndata: {json.dumps(d)}\n\n" for i, (e, d) in enumerate(events, 1))

    def handle(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v1/revocations/stream":
            seen.append(req.headers.get("authorization", ""))
            return httpx.Response(200, headers={"Content-Type": "text/event-stream"}, content=body.encode())
        return base.handle_request(req)

    return httpx.MockTransport(handle)


def _wait(cond: Callable[[], bool], seconds: float = 3) -> None:
    deadline = time.time() + seconds
    while not cond():
        if time.time() > deadline:
            pytest.fail("timed out")
        time.sleep(0.02)


def _refused(v: Verifier, token: str) -> bool:
    try:
        v.verify(token)
    except OgAuthError:
        return True
    return False


def test_stream_delivers_revocations() -> None:
    iss = FakeIssuer()
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    seen: list[str] = []
    events = [
        ("session_revoked", {"sid": "sess-9", "revoked_at": now}),
        ("user_revoked", {"user_id": "u-2", "tokens_valid_after": "2999-01-01T00:00:00Z"}),
        ("key_revoked", {"kid": "old-key"}),
    ]
    http = httpx.Client(transport=_streaming(iss, events, seen))
    v = Verifier(iss.issuer, "app-1", strict=True, api_key="ogk_test", http=http)
    try:
        # Only the stream knows about these; the snapshot is empty.
        _wait(lambda: _refused(v, iss.token(sid="sess-9")))
        assert _refused(v, iss.token(sub="u-2", sid="sess-2"))
        v.verify(iss.token(sid="sess-3"))
        assert seen and seen[0] == "Bearer ogk_test"
    finally:
        v.close()


def test_async_verifier() -> None:
    async def run() -> None:
        iss = FakeIssuer()
        async with await iss.async_verifier("app-1") as v:
            c = await v.verify(iss.token(sub="u1", roles=["admin"]))
            assert c.subject == "u1" and c.has_role("admin")
            assert (await v.authenticate("Bearer " + iss.token())).subject == "user-1"
            for bad in (iss.token(aud="other"), iss.token(ttl=-60), "not.a.jwt", FakeIssuer().token()):
                with pytest.raises(OgAuthError):
                    await v.verify(bad)
            with pytest.raises(OgAuthError) as exc:
                await v.authenticate(None)
            assert exc.value.code == "unauthenticated"

    asyncio.run(run())


def test_async_strict_mode() -> None:
    async def run() -> None:
        iss = FakeIssuer()
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        seen: list[str] = []
        http = httpx.AsyncClient(
            transport=_streaming(iss, [("session_revoked", {"sid": "sess-9", "revoked_at": now})], seen)
        )
        v = await AsyncVerifier.create(
            iss.issuer, "app-1", strict=True, api_key="ogk_test", http=http, poll_interval=0.05
        )
        try:
            await v.verify(iss.token(sid="sess-1"))
            deadline = time.time() + 3
            while True:
                try:
                    await v.verify(iss.token(sid="sess-9"))
                except OgAuthError:
                    break
                assert time.time() < deadline, "stream event not applied"
                await asyncio.sleep(0.02)
            # A snapshot change reaches it through the polling fallback too.
            iss.revocations = {"sessions": [{"sid": "sess-1", "revoked_at": now}], "users": []}
            deadline = time.time() + 3
            while True:
                try:
                    await v.verify(iss.token(sid="sess-1"))
                except OgAuthError:
                    break
                assert time.time() < deadline, "snapshot change not applied"
                await asyncio.sleep(0.02)
        finally:
            await v.aclose()

    asyncio.run(run())


def test_async_needs_api_key_in_strict_mode() -> None:
    with pytest.raises(ValueError, match="revocations:read"):
        AsyncVerifier("https://auth.test", "app-1", strict=True)
