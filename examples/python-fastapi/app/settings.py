"""Configuration from the environment (see examples/tasks-api.md)."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass


class ConfigError(Exception):
    """A required variable is missing or malformed."""


@dataclass(frozen=True)
class Settings:
    issuer: str
    app_id: str
    api_key: str | None = None
    webhook_secret: str | None = None
    m2m_audience: str = "https://tasks-api.local"
    port: int = 8092
    web_origin: str = "http://localhost:5173"

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> Settings:
        missing = [name for name in ("OGAUTH_ISSUER", "OGAUTH_APP_ID") if not env.get(name)]
        if missing:
            raise ConfigError(f"set {', '.join(missing)} (try: set -a; . ../.env.demo; set +a)")
        port = env.get("PORT") or "8092"
        if not port.isdigit():
            raise ConfigError(f"PORT must be a number, got {port!r}")
        return cls(
            issuer=env["OGAUTH_ISSUER"],
            app_id=env["OGAUTH_APP_ID"],
            # Empty strings count as unset, so `OGAUTH_API_KEY=` in a .env file turns the feature off.
            api_key=env.get("OGAUTH_API_KEY") or None,
            webhook_secret=env.get("OGAUTH_WEBHOOK_SECRET") or None,
            m2m_audience=env.get("OGAUTH_M2M_AUDIENCE") or "https://tasks-api.local",
            port=int(port),
            web_origin=env.get("WEB_ORIGIN") or "http://localhost:5173",
        )
