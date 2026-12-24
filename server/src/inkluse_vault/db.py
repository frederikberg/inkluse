"""The database connection and its migrations."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from alembic import command
from alembic.config import Config as AlembicConfig
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from inkluse_vault.config import DatabaseConfig
from inkluse_vault.format import storage_full

logger = logging.getLogger(__name__)

ALEMBIC_DIR = Path(__file__).resolve().parent / "migrations"
# Postgres's SQLSTATE for a disk with no room left.
_DISK_FULL = "53100"


class Database:
    """One engine and its sessions."""

    def __init__(self, config: DatabaseConfig) -> None:
        self.engine: AsyncEngine = create_async_engine(config.url, pool_size=config.pool_size)
        self._sessions = async_sessionmaker(self.engine, expire_on_commit=False)

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator[AsyncSession]:
        """
        A session inside one transaction, committed when the block ends without error.

        Raises:
            Refused: 507 storage_full when the database's disk is full
        """
        try:
            async with self._sessions() as session, session.begin():
                yield session
        except DBAPIError as exc:
            if getattr(exc.orig, "sqlstate", None) != _DISK_FULL:
                raise
            logger.error("The database's disk is full: %s", exc.orig)
            raise storage_full() from exc

    async def close(self) -> None:
        """Close every pooled connection."""
        await self.engine.dispose()


def alembic_config(url: str) -> AlembicConfig:
    """
    The Alembic configuration for one database.

    Args:
        url: SQLAlchemy URL of the database to migrate
    """
    config = AlembicConfig()
    config.set_main_option("script_location", str(ALEMBIC_DIR))
    config.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return config


def migrate(url: str) -> None:
    """Bring a database to the newest schema."""
    command.upgrade(alembic_config(url), "head")
