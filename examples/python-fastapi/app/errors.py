"""Every error as application/problem+json with {status, code, detail}.

The SDK's FastAPI dependencies raise HTTPException whose ``detail`` is already
an RFC 9457 problem (type, title, status, code, detail). FastAPI would wrap it
as ``{"detail": {...}}`` with application/json; these handlers unwrap it, and
give the API's own errors (and FastAPI's 404/405/422) the same shape.
"""

from __future__ import annotations

from collections.abc import Mapping
from http import HTTPStatus
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

PROBLEM_JSON = "application/problem+json"

_DEFAULT_CODES = {400: "invalid_request", 404: "not_found", 405: "method_not_allowed"}


def problem(status: int, code: str, detail: str, headers: Mapping[str, str] | None = None) -> JSONResponse:
    body = {"status": status, "code": code, "detail": detail}
    return JSONResponse(body, status_code=status, media_type=PROBLEM_JSON, headers=headers)


class APIError(Exception):
    """An error the API answers with, e.g. APIError(404, "not_found", "No such task.")."""

    def __init__(self, status: int, code: str, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail


def install(app: FastAPI) -> None:
    @app.exception_handler(APIError)
    async def api_error(_: Request, exc: APIError) -> JSONResponse:
        return problem(exc.status, exc.code, exc.detail)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        detail: Any = exc.detail
        if isinstance(detail, dict) and "code" in detail:
            # From ogauth.fastapi: keep the SDK's problem and its headers
            # (WWW-Authenticate, Retry-After, Cache-Control: no-store).
            return JSONResponse(detail, status_code=exc.status_code, media_type=PROBLEM_JSON, headers=exc.headers)
        code = _DEFAULT_CODES.get(exc.status_code, HTTPStatus(exc.status_code).phrase.lower().replace(" ", "_"))
        return problem(exc.status_code, code, str(detail), headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        first = exc.errors()[0] if exc.errors() else {}
        where = ".".join(str(p) for p in first.get("loc", ()) if p != "body")
        message = first.get("msg", "Malformed request.")
        return problem(400, "invalid_request", f"{where}: {message}" if where else message)
