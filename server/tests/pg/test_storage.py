"""What the database and blob volume hold: sealed bytes, in the schema the migrations make."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy.ext.asyncio import create_async_engine

from inkluse_vault.models import Base
from tests.support.build import ChaCha20Poly1305, hh
from tests.support.world import Vault, b64


def test_a_dump_of_a_tenant_holds_no_plaintext(vault: Vault) -> None:
    """Entries and blobs reach the vault sealed: neither the database dump nor the blob
    volume contains a byte of what was written, though both hold the tenant's data."""
    marker = b"plaintext-marker-" + os.urandom(8).hex().encode()
    tenant = vault.tenant(devices=1)
    writer = tenant.writer()
    batch = writer.epoch_batch(marker + b" in a message", b"and " + marker)
    assert tenant.append(batch).status_code == 200
    blob = os.urandom(16).hex()
    key, nonce = os.urandom(32), os.urandom(12)
    chunk = ChaCha20Poly1305(key).encrypt(nonce, marker * 10, None)
    writer_subject = tenant.writers[tenant.devices[0].id]
    assert (
        tenant.request("PUT", f"/blobs/{blob}/chunks/0", writer_subject, content=chunk).status_code
        == 200
    )
    complete = {"chunk_count": 1, "ciphertext_hash": b64(hh(chunk))}
    assert (
        tenant.request("POST", f"/blobs/{blob}/complete", writer_subject, json=complete).status_code
        == 200
    )

    code, dump = vault.postgres.exec(
        ["pg_dump", "--data-only", "-U", vault.postgres.username, vault.postgres.dbname]
    )
    assert code == 0, dump
    assert tenant.owner.anchor.hex().encode() in dump
    assert batch[1][84:].hex().encode() in dump
    assert marker not in dump and marker.hex().encode() not in dump

    files = [p for p in Path(vault.config.blobs.path).rglob("*") if p.is_file()]
    assert any(p.read_bytes() == chunk for p in files)
    assert not any(marker in p.read_bytes() for p in files)


def test_the_migrations_make_exactly_the_models_schema(vault: Vault) -> None:
    """A model changed without a migration shows here as a difference."""

    async def differences() -> list[object]:
        engine = create_async_engine(vault.postgres.get_connection_url())
        async with engine.connect() as connection:
            found = await connection.run_sync(
                lambda c: compare_metadata(MigrationContext.configure(c), Base.metadata)
            )
        await engine.dispose()
        return list(found)

    assert asyncio.run(differences()) == []
