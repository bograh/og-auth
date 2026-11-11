"""Typed client for the Og-Auth Admin API."""

from __future__ import annotations

import time
import uuid
from typing import Any
from urllib.parse import quote

import httpx


class AdminError(Exception):
    """An error answer from the Admin API (RFC 9457 problem details)."""

    def __init__(self, status: int, code: str, detail: str, fields: dict[str, str], request_id: str | None) -> None:
        super().__init__(detail)
        self.status = status
        self.code = code
        self.detail = detail
        self.fields = fields
        self.request_id = request_id


class AdminClient:
    """Calls the Admin API with an API key.

    Network errors, 429 and 5xx are retried with backoff; POSTs carry one
    Idempotency-Key across retries, so a retry never creates a duplicate.
    ``project`` acts in another project (needs a default-project key with
    ``projects:manage``).
    """

    def __init__(
        self,
        issuer: str,
        api_key: str,
        *,
        project: str | None = None,
        retries: int = 3,
        backoff: float = 0.2,
        http: httpx.Client | None = None,
    ) -> None:
        if not issuer.startswith(("https://", "http://")):
            raise ValueError("og-auth: issuer must be the http(s) URL of your Og-Auth server")
        if not api_key:
            raise ValueError("og-auth: an API key is required")
        self._base = issuer.rstrip("/")
        self._key = api_key
        self._project = project
        self._retries = retries
        self._backoff = backoff
        self._http = http or httpx.Client(timeout=30.0)

    def for_project(self, project: str) -> AdminClient:
        """A client like this one that acts in another project."""
        return AdminClient(
            self._base, self._key, project=project, retries=self._retries, backoff=self._backoff, http=self._http
        )

    def request(self, method: str, path: str, body: Any = None, params: dict[str, Any] | None = None) -> Any:
        headers = {"Authorization": f"Bearer {self._key}", "Accept": "application/json"}
        if self._project:
            headers["Og-Auth-Project"] = self._project
        if method == "POST":
            headers["Idempotency-Key"] = str(uuid.uuid4())
        last: Exception = AdminError(0, "request_failed", "og-auth: request failed", {}, None)
        for attempt in range(self._retries + 1):
            wait = self._backoff * 2**attempt
            try:
                res = self._http.request(method, self._base + path, headers=headers, json=body, params=params)
            except httpx.HTTPError:
                # Never echo the URL or key.
                last = AdminError(0, "network_error", "og-auth: request to Og-Auth failed", {}, None)
            else:
                if res.is_success:
                    return None if res.status_code == 204 or not res.content else res.json()
                try:
                    p = res.json()
                except ValueError:
                    p = {}
                fields = {e["field"]: e["message"] for e in p.get("errors") or [] if "field" in e}
                err = AdminError(
                    res.status_code,
                    p.get("code", "request_failed"),
                    p.get("detail") or f"Og-Auth answered {res.status_code}",
                    fields,
                    p.get("request_id"),
                )
                if res.status_code != 429 and res.status_code < 500:
                    raise err
                last = err
                retry_after = res.headers.get("Retry-After", "")
                if retry_after.isdigit():
                    wait = min(int(retry_after), 30)
            if attempt < self._retries:
                time.sleep(wait)
        raise last

    # --- users ----------------------------------------------------------

    def list_users(
        self, *, q: str | None = None, status: str | None = None, limit: int | None = None, cursor: str | None = None
    ) -> dict[str, Any]:
        params = {
            k: v for k, v in {"q": q, "status": status, "limit": limit, "cursor": cursor}.items() if v is not None
        }
        result: dict[str, Any] = self.request("GET", "/v1/admin/users", params=params)
        return result

    def get_user(self, user_id: str) -> dict[str, Any]:
        result: dict[str, Any] = self.request("GET", f"/v1/admin/users/{quote(user_id)}")
        return result

    def create_user(self, email: str, **fields: Any) -> dict[str, Any]:
        result: dict[str, Any] = self.request("POST", "/v1/admin/users", {"email": email, **fields})
        return result

    def update_user(self, user_id: str, **fields: Any) -> dict[str, Any]:
        result: dict[str, Any] = self.request("PATCH", f"/v1/admin/users/{quote(user_id)}", fields)
        return result

    def disable_user(self, user_id: str) -> dict[str, Any]:
        result: dict[str, Any] = self.request("POST", f"/v1/admin/users/{quote(user_id)}/disable")
        return result

    def delete_user(self, user_id: str, *, hard: bool = False) -> None:
        self.request("DELETE", f"/v1/admin/users/{quote(user_id)}", params={"hard": "true"} if hard else None)

    # --- sessions -------------------------------------------------------

    def revoke_session(self, session_id: str) -> None:
        self.request("DELETE", f"/v1/admin/sessions/{quote(session_id)}")

    def revoke_all_sessions(self, user_id: str) -> None:
        self.request("DELETE", f"/v1/admin/users/{quote(user_id)}/sessions")

    def introspect(self, token: str) -> dict[str, Any]:
        result: dict[str, Any] = self.request("POST", "/v1/admin/introspect", {"token": token})
        return result
