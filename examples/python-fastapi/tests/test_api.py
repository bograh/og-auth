"""The contract in examples/tasks-api.md, with real signed tokens."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections.abc import Callable
from dataclasses import replace

import httpx
from fastapi.testclient import TestClient
from ogauth.testing import FakeIssuer

from app.main import create_app
from app.settings import Settings

from .conftest import ADMIN, MEMBER, WEB_ORIGIN, WEBHOOK_SECRET, FakeAdminAPI, bearer

Mint = Callable[..., str]


def assert_problem(r: httpx.Response, status: int, code: str) -> None:
    assert r.status_code == status, r.text
    assert r.headers["content-type"] == "application/problem+json"
    body = r.json()
    assert body["status"] == status and body["code"] == code and body["detail"]


# --- basics -----------------------------------------------------------------


def test_healthz(client: TestClient) -> None:
    r = client.get("/healthz")
    assert r.status_code == 204 and r.content == b""


def test_no_token_is_401(client: TestClient) -> None:
    r = client.get("/api/me")
    assert_problem(r, 401, "unauthenticated")
    assert r.headers["www-authenticate"] == "Bearer"
    # Authentication comes before body validation.
    assert_problem(client.post("/api/tasks", content=b"{"), 401, "unauthenticated")


def test_bad_tokens_are_401(client: TestClient, user_token: Mint) -> None:
    assert_problem(client.get("/api/me", headers=bearer("not.a.jwt")), 401, "invalid_token")
    assert_problem(client.get("/api/me", headers=bearer(user_token(ttl=-60))), 401, "invalid_token")
    r = client.get("/api/me", headers=bearer(FakeIssuer().token(aud="app_tasks")))  # another signing key
    assert_problem(r, 401, "invalid_token")


def test_me(client: TestClient, user_token: Mint) -> None:
    r = client.get("/api/me", headers=bearer(user_token(sid="sess_1", amr=["pwd", "mfa"])))
    me = r.json()
    assert me["user_id"] == "user_ama" and me["session_id"] == "sess_1"
    assert me["org_id"] is None and me["roles"] == [] and me["permissions"] == [] and me["mfa"] is True
    assert isinstance(me["auth_time"], int) and me["expires_at"] > time.time()

    r = client.get("/api/me", headers=bearer(user_token(org_id="org_a", roles=["tasks:admin"], perms=ADMIN)))
    assert r.json()["org_id"] == "org_a" and r.json()["permissions"] == ADMIN


# --- tasks ------------------------------------------------------------------


def test_personal_mode_is_403(client: TestClient, user_token: Mint) -> None:
    h = bearer(user_token())  # no org_id, so no permissions
    assert_problem(client.get("/api/tasks", headers=h), 403, "insufficient_permission")
    assert_problem(client.post("/api/tasks", headers=h, json={"title": "x"}), 403, "insufficient_permission")


def test_crud_is_scoped_per_org(client: TestClient, user_token: Mint) -> None:
    a = bearer(user_token(org_id="org_a", perms=MEMBER))
    b = bearer(user_token(sub="user_kofi", org_id="org_b", perms=MEMBER))

    r = client.post("/api/tasks", headers=a, json={"title": "  Ship the demo  "})
    assert r.status_code == 201
    task = r.json()
    assert task["title"] == "Ship the demo" and task["done"] is False and task["created_by"] == "user_ama"
    assert set(task) == {"id", "title", "done", "created_by", "created_at"}
    client.post("/api/tasks", headers=a, json={"title": "Second"})

    assert [t["title"] for t in client.get("/api/tasks", headers=a).json()["tasks"]] == ["Ship the demo", "Second"]
    assert client.get("/api/tasks", headers=b).json() == {"tasks": []}

    # Another organization's task is not found, not forbidden.
    assert_problem(client.patch(f"/api/tasks/{task['id']}", headers=b, json={"done": True}), 404, "not_found")

    r = client.patch(f"/api/tasks/{task['id']}", headers=a, json={"done": True})
    assert r.status_code == 200 and r.json()["done"] is True
    assert_problem(client.patch("/api/tasks/nope", headers=a, json={"done": True}), 404, "not_found")


def test_bad_bodies_are_400(client: TestClient, user_token: Mint) -> None:
    h = bearer(user_token(org_id="org_a", perms=MEMBER))
    for body in ({"title": "   "}, {"title": "x" * 201}, {"title": 5}, {}):
        assert_problem(client.post("/api/tasks", headers=h, json=body), 400, "invalid_request")
    r = client.post("/api/tasks", headers={**h, "Content-Type": "application/json"}, content=b"{not json")
    assert_problem(r, 400, "invalid_request")
    assert client.post("/api/tasks", headers=h, json={"title": "x" * 200}).status_code == 201

    task = client.post("/api/tasks", headers=h, json={"title": "t"}).json()
    assert_problem(client.patch(f"/api/tasks/{task['id']}", headers=h, json={"done": "yes"}), 400, "invalid_request")


def test_delete_needs_tasks_delete(client: TestClient, user_token: Mint) -> None:
    member = bearer(user_token(org_id="org_a", perms=MEMBER))
    admin = bearer(user_token(org_id="org_a", perms=ADMIN))
    task = client.post("/api/tasks", headers=member, json={"title": "t"}).json()

    assert_problem(client.delete(f"/api/tasks/{task['id']}", headers=member), 403, "insufficient_permission")
    assert client.delete(f"/api/tasks/{task['id']}", headers=admin).status_code == 204
    assert_problem(client.delete(f"/api/tasks/{task['id']}", headers=admin), 404, "not_found")


def test_export_needs_mfa_and_recent_auth(client: TestClient, user_token: Mint) -> None:
    now = int(time.time())
    client.post("/api/tasks", headers=bearer(user_token(org_id="org_a", perms=MEMBER)), json={"title": "t"})

    member = user_token(org_id="org_a", perms=MEMBER, amr=["pwd", "mfa"])
    assert_problem(client.post("/api/tasks/export", headers=bearer(member)), 403, "insufficient_permission")

    no_mfa = user_token(org_id="org_a", perms=ADMIN, amr=["pwd"])
    assert_problem(client.post("/api/tasks/export", headers=bearer(no_mfa)), 403, "mfa_required")

    stale = user_token(org_id="org_a", perms=ADMIN, amr=["pwd", "mfa"], auth_time=now - 600)
    assert_problem(client.post("/api/tasks/export", headers=bearer(stale)), 403, "reauthentication_required")

    fresh = user_token(org_id="org_a", perms=ADMIN, amr=["pwd", "mfa"], auth_time=now - 60)
    r = client.post("/api/tasks/export", headers=bearer(fresh))
    assert r.status_code == 200
    body = r.json()
    assert body["org_id"] == "org_a" and [t["title"] for t in body["tasks"]] == ["t"]
    assert abs(body["exported_at"] - now) < 5


# --- machine tokens ---------------------------------------------------------


def test_internal_summary_takes_machine_tokens(client: TestClient, user_token: Mint, machine_token: Mint) -> None:
    a = bearer(user_token(org_id="org_a", perms=ADMIN))
    t = client.post("/api/tasks", headers=a, json={"title": "one"}).json()
    client.post("/api/tasks", headers=a, json={"title": "two"})
    client.patch(f"/api/tasks/{t['id']}", headers=a, json={"done": True})

    r = client.get("/internal/summary", headers=bearer(machine_token()))
    assert r.status_code == 200, r.text
    assert r.json()["organizations"] == [{"org_id": "org_a", "total": 2, "done": 1}]
    assert isinstance(r.json()["generated_at"], int)


def test_internal_summary_needs_the_scope(client: TestClient, machine_token: Mint) -> None:
    r = client.get("/internal/summary", headers=bearer(machine_token(scope="tasks:other")))
    assert_problem(r, 403, "insufficient_scope")
    assert_problem(client.get("/internal/summary"), 401, "unauthenticated")


def test_machine_token_refused_on_api(client: TestClient, machine_token: Mint) -> None:
    assert_problem(client.get("/api/me", headers=bearer(machine_token())), 401, "invalid_token")
    # Even one minted for the app's audience: the user verifier never takes machine tokens.
    assert_problem(client.get("/api/me", headers=bearer(machine_token(aud="app_tasks"))), 401, "invalid_token")


def test_user_token_refused_on_internal(client: TestClient, user_token: Mint, issuer: FakeIssuer) -> None:
    token = user_token(org_id="org_a", perms=ADMIN, scope="tasks:report")
    assert_problem(client.get("/internal/summary", headers=bearer(token)), 401, "invalid_token")
    # Even one minted for the machine audience.
    token = issuer.token(aud="https://tasks-api.local", scope="tasks:report")
    assert_problem(client.get("/internal/summary", headers=bearer(token)), 401, "invalid_token")


# --- webhooks and activity --------------------------------------------------


def sign(body: bytes, secret: str = WEBHOOK_SECRET, ts: int | None = None) -> dict[str, str]:
    t = str(ts if ts is not None else int(time.time()))
    v1 = hmac.new(secret.encode(), t.encode() + b"." + body, hashlib.sha256).hexdigest()
    return {"Og-Auth-Signature": f"t={t},v1={v1}", "Content-Type": "application/json"}


def event(n: int, type_: str = "user.created") -> bytes:
    return json.dumps(
        {"id": f"evt_{n}", "type": type_, "created_at": f"2026-11-18T12:00:{n:02d}Z", "data": {}}
    ).encode()


def test_webhook_good_signature_shows_in_activity(client: TestClient, user_token: Mint) -> None:
    for n in range(25):
        body = event(n)
        assert client.post("/webhooks/ogauth", content=body, headers=sign(body)).status_code == 204
    # A redelivery is recorded once.
    body = event(24)
    assert client.post("/webhooks/ogauth", content=body, headers=sign(body)).status_code == 204

    r = client.get("/api/activity", headers=bearer(user_token()))
    events = r.json()["events"]
    assert len(events) == 20
    assert events[0] == {"id": "evt_24", "type": "user.created", "created_at": "2026-11-18T12:00:24Z"}
    assert events[-1]["id"] == "evt_5"
    assert_problem(client.get("/api/activity"), 401, "unauthenticated")


def test_webhook_bad_signature_is_400(client: TestClient) -> None:
    body = event(1)
    for headers in (
        sign(body, secret="whsec_wrong"),
        sign(body, ts=int(time.time()) - 3600),  # replayed
        {"Content-Type": "application/json"},
        {"Og-Auth-Signature": "garbage"},
    ):
        assert_problem(client.post("/webhooks/ogauth", content=body, headers=headers), 400, "invalid_signature")
    # Signed, then tampered with.
    assert_problem(client.post("/webhooks/ogauth", content=event(2), headers=sign(body)), 400, "invalid_signature")


def test_webhook_signed_garbage_is_400(client: TestClient) -> None:
    for body in (b"not json", b"[1]", b'{"type": "x"}'):
        r = client.post("/webhooks/ogauth", content=body, headers=sign(body))
        assert r.status_code == 400 and r.json()["code"] in ("invalid_request", "invalid_signature")


def test_webhook_not_configured(issuer: FakeIssuer, settings: Settings) -> None:
    app = create_app(replace(settings, webhook_secret=None), transport=issuer.transport())
    with TestClient(app) as c:
        body = event(1)
        assert_problem(c.post("/webhooks/ogauth", content=body, headers=sign(body)), 503, "not_configured")


# --- the API key: revoke-all and strict verification ------------------------


def test_revoke_all_not_configured(client: TestClient, user_token: Mint) -> None:
    r = client.post("/api/sessions/revoke-all", headers=bearer(user_token()))
    assert_problem(r, 503, "not_configured")
    assert_problem(client.post("/api/sessions/revoke-all"), 401, "unauthenticated")


def test_revoke_all_calls_the_admin_api(issuer: FakeIssuer, settings: Settings, user_token: Mint) -> None:
    fake = FakeAdminAPI()
    app = create_app(
        replace(settings, api_key="ogk_test"), transport=issuer.transport(), admin=fake.client(issuer.issuer)
    )
    with TestClient(app) as c:
        assert c.post("/api/sessions/revoke-all", headers=bearer(user_token())).status_code == 204
    assert fake.calls == [("DELETE", "/v1/admin/users/user_ama/sessions")]


def test_revoke_all_admin_error(issuer: FakeIssuer, settings: Settings, user_token: Mint) -> None:
    fake = FakeAdminAPI(status=403)
    app = create_app(
        replace(settings, api_key="ogk_test"), transport=issuer.transport(), admin=fake.client(issuer.issuer)
    )
    with TestClient(app) as c:
        assert_problem(c.post("/api/sessions/revoke-all", headers=bearer(user_token())), 502, "upstream_error")


def test_strict_mode_refuses_revoked_sessions(issuer: FakeIssuer, settings: Settings, user_token: Mint) -> None:
    issuer.revocations["sessions"] = [{"sid": "sess_revoked", "revoked_at": "2026-11-18T00:00:00Z"}]
    app = create_app(
        replace(settings, api_key="ogk_test"), transport=issuer.transport(), admin=FakeAdminAPI().client(issuer.issuer)
    )
    with TestClient(app) as c:
        assert c.get("/api/me", headers=bearer(user_token(sid="sess_ok"))).status_code == 200
        r = c.get("/api/me", headers=bearer(user_token(sid="sess_revoked")))
        assert_problem(r, 401, "invalid_token")
        assert r.json()["detail"] == "The session has been revoked."


# --- CORS -------------------------------------------------------------------


def test_cors_preflight(client: TestClient) -> None:
    r = client.options(
        "/api/tasks",
        headers={
            "Origin": WEB_ORIGIN,
            "Access-Control-Request-Method": "PATCH",
            "Access-Control-Request-Headers": "authorization,content-type",
        },
    )
    assert r.status_code == 200
    assert r.headers["access-control-allow-origin"] == WEB_ORIGIN
    assert set(r.headers["access-control-allow-methods"].split(", ")) == {"GET", "POST", "PATCH", "DELETE"}
    assert "authorization" in r.headers["access-control-allow-headers"].lower()
    assert "access-control-allow-credentials" not in r.headers


def test_cors_refuses_other_origins(client: TestClient) -> None:
    r = client.options("/api/tasks", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"})
    assert r.status_code == 400 and "access-control-allow-origin" not in r.headers
    # Errors carry CORS headers too, so the browser app can read them.
    r = client.get("/api/me", headers={"Origin": WEB_ORIGIN})
    assert r.status_code == 401 and r.headers["access-control-allow-origin"] == WEB_ORIGIN


def test_unknown_route_is_problem(client: TestClient) -> None:
    assert_problem(client.get("/nope"), 404, "not_found")
