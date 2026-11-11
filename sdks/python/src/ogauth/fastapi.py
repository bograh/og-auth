"""FastAPI integration.

verifier = Verifier("https://auth.example.com", "<app id>")
auth = Authenticated(verifier)

@app.get("/me")
def me(claims: Claims = Depends(auth)): ...

@app.post("/refunds")
def refund(claims: Claims = Depends(Authenticated(verifier, require_permission("billing:refund")))): ...
"""

from __future__ import annotations

from fastapi import HTTPException, Request

from .verifier import Check, Claims, OgAuthError, Verifier


def _http_error(e: OgAuthError) -> HTTPException:
    headers = {"Cache-Control": "no-store"}
    if e.challenge:
        headers["WWW-Authenticate"] = e.challenge
    if e.retry_after:
        headers["Retry-After"] = e.retry_after
    return HTTPException(status_code=e.status, detail=e.problem(), headers=headers)


class Authenticated:
    """A dependency that verifies the bearer token and runs checks."""

    def __init__(self, verifier: Verifier, *checks: Check) -> None:
        self.verifier = verifier
        self.checks = checks

    def __call__(self, request: Request) -> Claims:
        try:
            claims = self.verifier.authenticate(request.headers.get("authorization"))
        except OgAuthError as e:
            raise _http_error(e) from None
        for check in self.checks:
            if (err := check(claims)) is not None:
                raise _http_error(err)
        request.state.ogauth = claims
        return claims
