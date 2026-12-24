"""Run the vault: migrate the database, then serve."""

from __future__ import annotations

import logging

import uvicorn

from inkluse_vault.app import create_app
from inkluse_vault.config import load_config
from inkluse_vault.db import migrate


def main() -> None:
    """Load the configuration, bring the schema up to date and serve until stopped."""
    config = load_config()
    logging.basicConfig(level=config.server.log_level)
    migrate(config.database.url)
    uvicorn.run(
        create_app(config),
        host=config.server.host,
        port=config.server.port,
        log_level=config.server.log_level.lower(),
        proxy_headers=True,
    )


if __name__ == "__main__":
    main()
