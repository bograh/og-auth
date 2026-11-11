"""The SDK against a real Og-Auth server (GAP-029).

Run by the product end-to-end suite (e2e/), which starts the server and
sets OGAUTH_LIVE_ISSUER, OGAUTH_LIVE_APP_ID and OGAUTH_LIVE_API_KEY. The key
needs users:write, sessions:write and revocations:read.
"""

import asyncio
import os
import time
import uuid
from collections.abc import Awaitable, Callable

import httpx
import pytest

from ogauth import AdminClient, AsyncVerifier, OgAuthError, Verifier

ISSUER = os.environ.get("OGAUTH_LIVE_ISSUER", "")
APP_ID = os.environ.get("OGAUTH_LIVE_APP_ID", "")
API_KEY = os.environ.get("OGAUTH_LIVE_API_KEY", "")
PASSWORD = "live-test-passphrase-1"

pytestmark = pytest.mark.skipif(not ISSUER, reason="needs a running Og-Auth server (see e2e/)")


def _user(admin: AdminClient) -> str:
    email = f"py-{uuid.uuid4().hex[:12]}@example.com"
    admin.create_user(email, password=PASSWORD, email_verified=True)
    return email


def _sign_in(email: str) -> dict[str, str]:
    res = httpx.post(f"{ISSUER}/v1/signin/password", json={"app_id": APP_ID, "email": email, "password": PASSWORD})
    res.raise_for_status()
    body: dict[str, str] = res.json()
    return body


def _within(seconds: float, refused: Callable[[], bool]) -> float:
    start = time.monotonic()
    while not refused():
        assert time.monotonic() - start < seconds, f"revocation did not arrive within {seconds} s"
        time.sleep(0.005)
    return time.monotonic() - start


def test_sync_verifier_against_the_server() -> None:
    admin = AdminClient(ISSUER, API_KEY)
    email = _user(admin)
    tokens = _sign_in(email)
    v = Verifier(ISSUER, APP_ID, strict=True, api_key=API_KEY)
    try:
        claims = v.verify(tokens["access_token"])
        assert claims.session_id == tokens["session_id"] and claims.amr == ("pwd",)
        assert admin.list_users(q=email)["data"][0]["id"] == claims.subject

        time.sleep(0.3)  # let the stream connect

        def refused() -> bool:
            try:
                v.verify(tokens["access_token"])
            except OgAuthError:
                return True
            return False

        admin.revoke_session(tokens["session_id"])
        took = _within(5, refused)
        print(f"sync: session revocation reached the SDK in {took * 1000:.0f} ms")
        # A new session still works; revoking all of the user's sessions ends it too.
        second = _sign_in(email)
        v.verify(second["access_token"])
        admin.revoke_all_sessions(claims.subject)
        _within(5, lambda: _raises(lambda: v.verify(second["access_token"])))
    finally:
        v.close()


def _raises(f: Callable[[], object]) -> bool:
    try:
        f()
    except OgAuthError:
        return True
    return False


def test_async_verifier_against_the_server() -> None:
    async def run() -> None:
        admin = AdminClient(ISSUER, API_KEY)
        email = _user(admin)
        tokens = _sign_in(email)
        async with await AsyncVerifier.create(ISSUER, APP_ID, strict=True, api_key=API_KEY) as v:
            claims = await v.verify(tokens["access_token"])
            assert claims.session_id == tokens["session_id"]
            await asyncio.sleep(0.3)  # let the stream connect

            async def refused(f: Callable[[], Awaitable[object]]) -> bool:
                try:
                    await f()
                except OgAuthError:
                    return True
                return False

            await asyncio.to_thread(admin.revoke_session, tokens["session_id"])
            start = time.monotonic()
            while not await refused(lambda: v.verify(tokens["access_token"])):
                assert time.monotonic() - start < 5, "revocation did not reach the async verifier within 5 s"
                await asyncio.sleep(0.005)
            print(f"async: session revocation reached the SDK in {(time.monotonic() - start) * 1000:.0f} ms")

    asyncio.run(run())


def test_strict_mode_refuses_a_bad_key() -> None:
    with pytest.raises(ValueError, match="revocations:read"):
        Verifier(ISSUER, APP_ID, strict=True, api_key="ogk_not_a_real_key")
