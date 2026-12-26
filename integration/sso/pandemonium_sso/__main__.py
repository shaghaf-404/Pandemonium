"""Run the SSO gateway with ``python -m pandemonium_sso``."""
from __future__ import annotations

import uvicorn

from .app import app
from .config import Settings


def main() -> None:
    settings = Settings.from_env()
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="info")


if __name__ == "__main__":
    main()
