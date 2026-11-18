"""The Acme Tasks API (examples/tasks-api.md) on the Og-Auth Python SDK.

Two verifiers, one per kind of caller:

- user tokens (audience OGAUTH_APP_ID) for /api/*, strict when an API key is
  set, so a revoked session stops working within seconds;
- machine tokens (audience OGAUTH_M2M_AUDIENCE) for /internal/*.

A machine token is refused on /api/* (the user verifier never accepts one)
and a user token on /internal/* (wrong audience, and `machine_only`).
"""

from __future__ import annotations

import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Annotated, Any

import httpx
from fastapi import Depends, FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from ogauth import (
    AdminClient,
    AdminError,
    AsyncVerifier,
    Check,
    Claims,
    OgAuthError,
    WebhookError,
    require_mfa,
    require_permission,
    require_recent_auth,
    require_scope,
    verify_webhook,
)
from ogauth.fastapi import AsyncAuthenticated
from pydantic import BaseModel, StrictBool, StrictStr
from starlette.concurrency import run_in_threadpool

from . import errors
from .errors import APIError
from .settings import Settings
from .store import Event, EventLog, TaskStore

STEP_UP_SECONDS = 300  # export needs a sign-in within the last 5 minutes


# --- auth dependencies ------------------------------------------------------
#
# The verifiers are created in the lifespan (an AsyncVerifier must be created
# on the running event loop), so the dependencies look them up on app.state
# and hand them to the SDK's AsyncAuthenticated, which verifies the bearer
# token, runs the checks and raises the SDK's 401/403 problems.


def user(*checks: Check) -> Callable[[Request], Awaitable[Claims]]:
    """A user's token, for /api/*, passing every check."""

    async def dependency(request: Request) -> Claims:
        return await AsyncAuthenticated(request.app.state.user_verifier, *checks)(request)

    return dependency


def machine(*checks: Check) -> Callable[[Request], Awaitable[Claims]]:
    """A machine's token (client credentials), for /internal/*."""

    async def dependency(request: Request) -> Claims:
        return await AsyncAuthenticated(request.app.state.machine_verifier, machine_only, *checks)(request)

    return dependency


def machine_only(claims: Claims) -> OgAuthError | None:
    # accept_machine_tokens lets machine tokens in *as well as* user tokens.
    # The audience already keeps user tokens out; this makes it explicit.
    if claims.is_machine:
        return None
    return OgAuthError(
        401, "invalid_token", "This route accepts machine tokens only.", challenge='Bearer error="invalid_token"'
    )


def in_organization(claims: Claims) -> OgAuthError | None:
    # Tasks belong to the active organization. In personal mode the token has
    # no permissions, so require_permission already refuses it; this only
    # guards against a token that has permissions but no org_id.
    if claims.org_id:
        return None
    return OgAuthError(403, "insufficient_permission", "Pick an organization first.")


def tasks(permission: str, *more: Check) -> Callable[[Request], Awaitable[Claims]]:
    return user(require_permission(permission), in_organization, *more)


UserClaims = Annotated[Claims, Depends(user())]


# --- bodies -----------------------------------------------------------------


class NewTask(BaseModel):
    title: StrictStr


class TaskUpdate(BaseModel):
    done: StrictBool


# --- the app ----------------------------------------------------------------


def create_app(
    settings: Settings,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    admin: AdminClient | None = None,
) -> FastAPI:
    """Builds the API.

    ``transport`` replaces the network for the verifiers (tests pass
    ``FakeIssuer().transport()``); ``admin`` replaces the Admin API client.
    """

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        async with httpx.AsyncClient(transport=transport, timeout=10.0) as http:
            strict = settings.api_key is not None
            try:
                # Strict mode loads the revocation snapshot now, so an unreachable
                # issuer (or a refused key) stops the app at startup, not at the first request.
                app.state.user_verifier = await AsyncVerifier.create(
                    settings.issuer, settings.app_id, strict=strict, api_key=settings.api_key, http=http
                )
            except httpx.HTTPError as e:
                raise RuntimeError(f"could not load revocations from {settings.issuer}: {e}") from e
            app.state.machine_verifier = await AsyncVerifier.create(
                settings.issuer, settings.m2m_audience, accept_machine_tokens=True, http=http
            )
            try:
                yield
            finally:
                await app.state.user_verifier.aclose()
                await app.state.machine_verifier.aclose()

    app = FastAPI(title="Acme Tasks API", lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[settings.web_origin],
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
        allow_credentials=False,
    )
    errors.install(app)

    store = TaskStore()
    events = EventLog()
    if admin is None and settings.api_key:
        admin = AdminClient(settings.issuer, settings.api_key)

    @app.get("/healthz", status_code=204)
    async def healthz() -> Response:
        return Response(status_code=204)

    @app.get("/api/me")
    async def me(claims: UserClaims) -> dict[str, Any]:
        return {
            "user_id": claims.subject,
            "session_id": claims.session_id,
            "org_id": claims.org_id or None,
            "roles": list(claims.roles),
            "permissions": list(claims.permissions),
            "mfa": claims.has_mfa(),
            "auth_time": claims.auth_time,
            "expires_at": claims.expires_at,
        }

    @app.get("/api/tasks")
    async def list_tasks(claims: Annotated[Claims, Depends(tasks("tasks:read"))]) -> dict[str, Any]:
        return {"tasks": [t.to_json() for t in store.in_org(claims.org_id)]}

    @app.post("/api/tasks", status_code=201)
    async def create_task(claims: Annotated[Claims, Depends(tasks("tasks:write"))], body: NewTask) -> dict[str, Any]:
        title = body.title.strip()
        if not 1 <= len(title) <= 200:
            raise APIError(400, "invalid_request", "title must be 1 to 200 characters.")
        return store.create(claims.org_id, title, claims.subject).to_json()

    # Declared before /api/tasks/{task_id} so "export" is never taken for an ID.
    @app.post("/api/tasks/export")
    async def export_tasks(
        claims: Annotated[Claims, Depends(tasks("tasks:export", require_mfa(), require_recent_auth(STEP_UP_SECONDS)))],
    ) -> dict[str, Any]:
        return {
            "exported_at": int(time.time()),
            "org_id": claims.org_id,
            "tasks": [t.to_json() for t in store.in_org(claims.org_id)],
        }

    @app.patch("/api/tasks/{task_id}")
    async def update_task(
        claims: Annotated[Claims, Depends(tasks("tasks:write"))], task_id: str, body: TaskUpdate
    ) -> dict[str, Any]:
        task = store.get(claims.org_id, task_id)
        if task is None:
            raise APIError(404, "not_found", "No such task in this organization.")
        task.done = body.done
        return task.to_json()

    @app.delete("/api/tasks/{task_id}", status_code=204)
    async def delete_task(claims: Annotated[Claims, Depends(tasks("tasks:delete"))], task_id: str) -> Response:
        if not store.delete(claims.org_id, task_id):
            raise APIError(404, "not_found", "No such task in this organization.")
        return Response(status_code=204)

    @app.post("/api/sessions/revoke-all", status_code=204)
    async def revoke_all(claims: UserClaims) -> Response:
        if admin is None:
            raise APIError(503, "not_configured", "Set OGAUTH_API_KEY to revoke sessions.")
        try:
            # AdminClient is synchronous (and retries with sleeps): keep it off the event loop.
            await run_in_threadpool(admin.revoke_all_sessions, claims.subject)
        except AdminError as e:
            raise APIError(502, "upstream_error", f"Og-Auth refused the revocation: {e.detail}") from None
        return Response(status_code=204)

    @app.get("/api/activity")
    async def activity(_: UserClaims) -> dict[str, Any]:
        return {"events": [e.to_json() for e in events.latest()]}

    @app.post("/webhooks/ogauth", status_code=204)
    async def webhook(request: Request) -> Response:
        if not settings.webhook_secret:
            raise APIError(503, "not_configured", "Set OGAUTH_WEBHOOK_SECRET to receive webhooks.")
        # The signature covers the bytes as sent: verify before any JSON parsing.
        raw = await request.body()
        try:
            event = verify_webhook(settings.webhook_secret, request.headers.get("og-auth-signature"), raw)
        except WebhookError as e:
            raise APIError(400, "invalid_signature", str(e)) from None
        except ValueError:
            # Signed correctly, but not JSON (verify_webhook's json.loads raised).
            raise APIError(400, "invalid_request", "The body is not JSON.") from None
        if not isinstance(event.get("id"), str) or not isinstance(event.get("type"), str):
            raise APIError(400, "invalid_request", "The event has no id or type.")
        events.add(Event(id=event["id"], type=event["type"], created_at=event.get("created_at")))
        return Response(status_code=204)

    @app.get("/internal/summary")
    async def summary(_: Annotated[Claims, Depends(machine(require_scope("tasks:report")))]) -> dict[str, Any]:
        return {"generated_at": int(time.time()), "organizations": store.summary()}

    return app


def create_app_from_env() -> FastAPI:
    """For ``uvicorn --factory app.main:create_app_from_env``."""
    return create_app(Settings.from_env())
