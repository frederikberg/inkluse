"""A write that finds the vault's own storage full is refused as such, and leaves nothing."""

from __future__ import annotations

import asyncio
import errno
import uuid
from pathlib import Path

import pytest
from sqlalchemy.exc import DBAPIError

from inkluse_vault.blobs import BlobStore
from inkluse_vault.config import DatabaseConfig
from inkluse_vault.db import Database
from inkluse_vault.format import Refused


def no_room(fd: int) -> None:
    """os.fsync on a volume with no room left."""
    raise OSError(errno.ENOSPC, "No space left on device")


def test_a_full_blob_volume_is_storage_full_and_keeps_no_partial_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Every way a blob reaches the volume; the partial file would hold the room it found."""
    store = BlobStore(tmp_path)
    tenant = uuid.uuid4()
    source = store.write_temp(tenant, b"x" * 100)
    monkeypatch.setattr("inkluse_vault.blobs.os.fsync", no_room)
    for write in (
        lambda: store.write_temp(tenant, b"chunk"),
        lambda: store.copy_temp(tenant, source, 10, 50),
    ):
        with pytest.raises(Refused) as refused:
            write()
        assert (refused.value.status, refused.value.code) == (507, "storage_full")
    assert list((tmp_path / str(tenant) / "tmp").iterdir()) == [source]


def test_another_write_failure_is_not_called_full(tmp_path: Path) -> None:
    """Only a volume without room is storage_full; a missing source stays an error."""
    store = BlobStore(tmp_path)
    with pytest.raises(FileNotFoundError):
        store.copy_temp(uuid.uuid4(), tmp_path / "absent", 0, 1)


class DiskFull(Exception):
    """What asyncpg raises when Postgres has no room left."""

    sqlstate = "53100"


def test_a_full_database_disk_is_storage_full() -> None:
    """A transaction that fails on Postgres's full disk is refused, not left a 500."""
    db = Database(DatabaseConfig(url="postgresql+asyncpg://vault@127.0.0.1:1/vault", pool_size=1))

    async def write() -> None:
        async with db.transaction():
            raise DBAPIError("INSERT", None, DiskFull())

    with pytest.raises(Refused) as refused:
        asyncio.run(write())
    assert (refused.value.status, refused.value.code) == (507, "storage_full")
