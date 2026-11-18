"""Fixtures: the app against an in-memory Og-Auth (ogauth.testing.FakeIssuer)."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from ogauth import AdminClient
from ogauth.testing import FakeIssuer

from app.main import create_app
from app.settings import Settings

APP_ID = "app_tasks"
M2M_AUDIENCE = "https://tasks-api.local"
WEBHOOK_SECRET = "whsec_test"
WEB_ORIGIN = "http://localhost:5173"

ADMIN = ["tasks:read", "tasks:write", "tasks:delete", "tasks:export"]
MEMBER = ["tasks:read", "tasks:write"]


@pytest.fixture
def issuer() -> FakeIssuer:
    return FakeIssuer()


@pytest.fixture
def settings(issuer: FakeIssuer) -> Settings:
    return Settings(issuer=issuer.issuer, app_id=APP_ID, webhook_secret=WEBHOOK_SECRET, m2m_audience=M2M_AUDIENCE)


@pytest.fixture
def client(issuer: FakeIssuer, settings: Settings) -> Iterator[TestClient]:
    # `with` runs the lifespan, which creates the verifiers.
    with TestClient(create_app(settings, transport=issuer.transport())) as c:
        yield c


@pytest.fixture
def user_token(issuer: FakeIssuer) -> Callable[..., str]:
    """A user's token for the Acme Tasks app. Pass org_id, perms, amr, auth_time..."""

    def mint(sub: str = "user_ama", **claims: Any) -> str:
        return issuer.token(sub=sub, aud=APP_ID, **claims)

    return mint


@pytest.fixture
def machine_token(issuer: FakeIssuer) -> Callable[..., str]:
    """A client credentials token: a client_id equal to sub, and no session."""

    def mint(scope: str = "tasks:report", aud: str = M2M_AUDIENCE) -> str:
        return issuer.token(sub="m2m_worker", aud=aud, sid="", client_id="m2m_worker", scope=scope)

    return mint


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


class FakeAdminAPI:
    """Records Admin API calls, behind a real AdminClient."""

    def __init__(self, status: int = 204) -> None:
        self.calls: list[tuple[str, str]] = []
        self.status = status

    def client(self, issuer: str) -> AdminClient:
        def handle(req: httpx.Request) -> httpx.Response:
            self.calls.append((req.method, req.url.path))
            if self.status == 204:
                return httpx.Response(204)
            return httpx.Response(self.status, json={"code": "forbidden", "detail": "missing scope"})

        return AdminClient(issuer, "ogk_test", retries=0, http=httpx.Client(transport=httpx.MockTransport(handle)))
