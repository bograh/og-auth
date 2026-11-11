import os

import django
import pytest

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "tests.django_settings")
django.setup()

from django.test import Client  # noqa: E402
from fastapi import Depends, FastAPI, Request  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import ogauth.django as og_django  # noqa: E402
from ogauth import Claims, require_role  # noqa: E402
from ogauth.fastapi import AsyncAuthenticated, Authenticated  # noqa: E402
from ogauth.testing import FakeIssuer  # noqa: E402


@pytest.fixture
def issuer() -> FakeIssuer:
    return FakeIssuer()


def test_fastapi(issuer: FakeIssuer) -> None:
    v = issuer.verifier("app-1")
    app = FastAPI()

    @app.get("/me")
    def me(claims: Claims = Depends(Authenticated(v))) -> dict[str, str]:  # noqa: B008
        return {"sub": claims.subject}

    @app.get("/admin")
    def admin(claims: Claims = Depends(Authenticated(v, require_role("admin")))) -> dict[str, str]:  # noqa: B008
        return {"ok": claims.subject}

    c = TestClient(app)
    r = c.get("/me")
    assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
    assert c.get("/me", headers={"Authorization": "Bearer " + issuer.token(sub="u1")}).json() == {"sub": "u1"}
    r = c.get("/admin", headers={"Authorization": "Bearer " + issuer.token()})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "insufficient_role"
    r = c.get("/me", headers={"Authorization": "Bearer " + issuer.token(aud="other")})
    assert r.status_code == 401 and "invalid_token" in r.headers["www-authenticate"]


def test_fastapi_async(issuer: FakeIssuer) -> None:
    from contextlib import asynccontextmanager
    from typing import Any

    holder: dict[str, Any] = {}

    @asynccontextmanager
    async def lifespan(_: FastAPI):  # type: ignore[no-untyped-def]
        holder["v"] = await issuer.async_verifier("app-1")
        yield
        await holder["v"].aclose()

    app = FastAPI(lifespan=lifespan)

    async def auth(request: Request) -> Claims:
        return await AsyncAuthenticated(holder["v"], require_role("admin"))(request)

    @app.get("/admin")
    async def admin(claims: Claims = Depends(auth)) -> dict[str, str]:  # noqa: B008
        return {"ok": claims.subject}

    with TestClient(app) as c:
        assert c.get("/admin").status_code == 401
        assert c.get("/admin", headers={"Authorization": "Bearer " + issuer.token()}).status_code == 403
        r = c.get("/admin", headers={"Authorization": "Bearer " + issuer.token(sub="u3", roles=["admin"])})
        assert r.json() == {"ok": "u3"}


def test_django(issuer: FakeIssuer) -> None:
    og_django._verifier = issuer.verifier("app-1")
    c = Client()
    r = c.get("/me")
    assert r.status_code == 401 and r["Content-Type"] == "application/problem+json"
    assert c.get("/me", HTTP_AUTHORIZATION="Bearer " + issuer.token(sub="u2")).json() == {"sub": "u2"}
    assert c.get("/admin", HTTP_AUTHORIZATION="Bearer " + issuer.token()).status_code == 403
    assert c.get("/admin", HTTP_AUTHORIZATION="Bearer " + issuer.token(roles=["admin"])).status_code == 200
    r = c.get("/me", HTTP_AUTHORIZATION="Bearer " + issuer.token(ttl=-60))
    assert r.status_code == 401 and r.json()["code"] == "invalid_token"
    assert c.get("/public").status_code == 200
