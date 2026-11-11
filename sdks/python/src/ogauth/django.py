"""Django integration.

settings.py::

    OGAUTH = {"ISSUER": "https://auth.example.com", "AUDIENCE": "<app id>"}
    MIDDLEWARE = [..., "ogauth.django.OgAuthMiddleware"]

views.py::

    from ogauth.django import login_required, permission_required

    @login_required
    def me(request): return JsonResponse({"user": request.ogauth.subject})

The middleware verifies a bearer token when one is sent and sets
``request.ogauth`` (claims, or None). The decorators refuse requests without
valid claims with the matching status and problem details.
"""

from __future__ import annotations

import functools
from collections.abc import Callable
from typing import Any, TypeVar

from django.conf import settings
from django.http import HttpRequest, HttpResponse, JsonResponse

from .verifier import Check, OgAuthError, Verifier, require_permission, require_role

_verifier: Verifier | None = None
_Handler = TypeVar("_Handler", bound=Callable[..., HttpResponse])


def get_verifier() -> Verifier:
    """The process-wide verifier, built from settings.OGAUTH on first use."""
    global _verifier
    if _verifier is None:
        cfg: dict[str, Any] = getattr(settings, "OGAUTH", {})
        _verifier = Verifier(
            cfg["ISSUER"], cfg["AUDIENCE"], strict=cfg.get("STRICT", False), api_key=cfg.get("API_KEY")
        )
    return _verifier


def _problem(e: OgAuthError) -> HttpResponse:
    res = JsonResponse(e.problem(), status=e.status, content_type="application/problem+json")
    res["Cache-Control"] = "no-store"
    if e.challenge:
        res["WWW-Authenticate"] = e.challenge
    if e.retry_after:
        res["Retry-After"] = e.retry_after
    return res


class OgAuthMiddleware:
    """Sets request.ogauth from the Authorization header (None without one)."""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        request.ogauth = None  # type: ignore[attr-defined]
        request.ogauth_error = None  # type: ignore[attr-defined]
        header = request.headers.get("Authorization")
        if header:
            try:
                request.ogauth = get_verifier().authenticate(header)  # type: ignore[attr-defined]
            except OgAuthError as e:
                request.ogauth_error = e  # type: ignore[attr-defined]
        return self.get_response(request)


def _guard(*checks: Check) -> Callable[[_Handler], _Handler]:
    def decorator(view: _Handler) -> _Handler:
        @functools.wraps(view)
        def wrapped(request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponse:
            claims = getattr(request, "ogauth", None)
            if claims is None:
                err = getattr(request, "ogauth_error", None) or OgAuthError(
                    401, "unauthenticated", "Send an access token in the Authorization header.", challenge="Bearer"
                )
                return _problem(err)
            for check in checks:
                if (e := check(claims)) is not None:
                    return _problem(e)
            return view(request, *args, **kwargs)

        return wrapped  # type: ignore[return-value]

    return decorator


def login_required(view: _Handler) -> _Handler:
    """Requires a valid access token."""
    return _guard()(view)


def role_required(role: str) -> Callable[[_Handler], _Handler]:
    return _guard(require_role(role))


def permission_required(permission: str) -> Callable[[_Handler], _Handler]:
    return _guard(require_permission(permission))


def checks_required(*checks: Check) -> Callable[[_Handler], _Handler]:
    return _guard(*checks)
