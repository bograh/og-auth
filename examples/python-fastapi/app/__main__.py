"""``python -m app``: serve on $HOST:$PORT (default 127.0.0.1:8092)."""

import os
import sys

import uvicorn

from .main import create_app
from .settings import ConfigError, Settings


def main() -> None:
    try:
        settings = Settings.from_env()
    except ConfigError as e:
        sys.exit(f"acme-tasks: {e}")
    # Loopback by default. setup.mjs sets HOST=0.0.0.0 so Og-Auth in Docker
    # can deliver webhooks here.
    uvicorn.run(create_app(settings), host=os.environ.get("HOST") or "127.0.0.1", port=settings.port)


if __name__ == "__main__":
    main()
