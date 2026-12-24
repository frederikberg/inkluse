"""
pg-layer fixtures: one Postgres container per session, migrated, and one vault
serving it through the test client. Tests never skip for a missing container
runtime: without one they fail.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from starlette.testclient import TestClient
from testcontainers.community.postgres import PostgresContainer

from inkluse_vault.app import create_app
from inkluse_vault.config import load_config
from inkluse_vault.db import migrate
from tests.support.issuer import TestIssuer
from tests.support.world import Vault

# renovate: datasource=docker depName=postgres
POSTGRES_IMAGE = "postgres:18.1-alpine"


@pytest.fixture(scope="session")
def postgres() -> Iterator[PostgresContainer]:
    """A migrated Postgres for the whole session."""
    with PostgresContainer(POSTGRES_IMAGE, driver="asyncpg") as container:
        migrate(container.get_connection_url())
        yield container


@pytest.fixture(scope="session")
def issuer() -> Iterator[TestIssuer]:
    """The session's token issuer."""
    issuer = TestIssuer()
    yield issuer
    issuer.close()


@pytest.fixture(scope="session")
def vault(
    postgres: PostgresContainer, issuer: TestIssuer, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[Vault]:
    """The vault under test, configured from the committed defaults plus the issuer."""
    environment = {
        **issuer.environment(),
        "INKLUSE_VAULT_DATABASE_URL": postgres.get_connection_url(),
        "INKLUSE_VAULT_BLOBS_PATH": str(tmp_path_factory.mktemp("blobs")),
        # Tests make many requests from few sign-ins.
        "INKLUSE_VAULT_LIMITS_REQUEST_BURST": "100000",
    }
    previous = {name: os.environ.get(name) for name in environment}
    os.environ.update(environment)
    try:
        config = load_config(override_path=Path("/nonexistent"))
    finally:
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
    with TestClient(create_app(config, sweeper=False)) as client:
        yield Vault(client=client, issuer=issuer, config=config, postgres=postgres)
