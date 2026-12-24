"""
Blob bytes on a filesystem volume.

Layout under blobs.path, one directory per tenant row:

    <tenant pk>/chunks/<blob hex>/<index>     a stored chunk of an incomplete upload
    <tenant pk>/blobs/<blob hex>              a complete blob: its chunks concatenated
    <tenant pk>/tmp/                          files being written; renamed into place

The database decides what exists (blob_chunks, blobs); a file without its row is
garbage the sweeper removes, never data. Every file is written under tmp/,
synced, and renamed, so a reader never sees a partial file. A write that fails
removes its partial file; one that fails for want of room is refused as 507
storage_full.
"""

from __future__ import annotations

import contextlib
import errno
import logging
import os
import shutil
import uuid
from collections.abc import Iterator
from pathlib import Path

from inkluse_vault.format import storage_full
from inkluse_vault.format.primitives import H2Stream

logger = logging.getLogger(__name__)

_READ_SIZE = 1 << 20
_FULL = frozenset({errno.ENOSPC, errno.EDQUOT})


@contextlib.contextmanager
def writing(path: Path) -> Iterator[None]:
    """
    Create the directory of `path`, remove `path` when the block fails, and refuse a
    write the volume has no room for.

    Raises:
        Refused: 507 storage_full when the volume or its quota is full
    """
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        yield
    except BaseException as exc:
        path.unlink(missing_ok=True)
        if isinstance(exc, OSError) and exc.errno in _FULL:
            logger.error("The blob volume is full: %s", exc)
            raise storage_full() from exc
        raise


class BlobStore:
    """The blob volume."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def _tenant(self, tenant: uuid.UUID) -> Path:
        return self.root / str(tenant)

    def chunk_path(self, tenant: uuid.UUID, blob: bytes, index: int) -> Path:
        """Where a stored chunk lives."""
        return self._tenant(tenant) / "chunks" / blob.hex() / str(index)

    def blob_path(self, tenant: uuid.UUID, blob: bytes) -> Path:
        """Where a complete blob lives."""
        return self._tenant(tenant) / "blobs" / blob.hex()

    def write_temp(self, tenant: uuid.UUID, data: bytes) -> Path:
        """Write bytes to a new synced file under the tenant's tmp/."""
        path = self._tenant(tenant) / "tmp" / uuid.uuid4().hex
        with writing(path), path.open("xb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        return path

    def copy_temp(self, tenant: uuid.UUID, source: Path, offset: int, size: int) -> Path:
        """Copy `size` bytes of a file from `offset` into a new synced file under tmp/."""
        path = self._tenant(tenant) / "tmp" / uuid.uuid4().hex
        with writing(path), source.open("rb") as file, path.open("xb") as out:
            file.seek(offset)
            remaining = size
            while remaining:
                piece = file.read(min(_READ_SIZE, remaining))
                if not piece:
                    raise OSError(f"{source} ends before offset {offset + size}")
                out.write(piece)
                remaining -= len(piece)
            out.flush()
            os.fsync(out.fileno())
        return path

    def place(self, temp: Path, target: Path) -> None:
        """Rename a synced temporary file into place; it is removed if that fails."""
        with writing(temp):
            target.parent.mkdir(parents=True, exist_ok=True)
            os.replace(temp, target)

    def assemble(self, tenant: uuid.UUID, blob: bytes, count: int) -> tuple[Path, bytes, int]:
        """
        Concatenate chunks 0..count-1 into one temporary file and hash it.

        Returns:
            The temporary file, H2 of its bytes, and its size
        """
        path = self._tenant(tenant) / "tmp" / uuid.uuid4().hex
        digest = H2Stream()
        size = 0
        with writing(path), path.open("xb") as out:
            for index in range(count):
                with self.chunk_path(tenant, blob, index).open("rb") as chunk:
                    while piece := chunk.read(_READ_SIZE):
                        digest.update(piece)
                        out.write(piece)
                        size += len(piece)
            out.flush()
            os.fsync(out.fileno())
        return path, digest.digest(), size

    def discard(self, path: Path) -> None:
        """Remove a temporary file, if it is there."""
        path.unlink(missing_ok=True)

    def remove_chunks(self, tenant: uuid.UUID, blob: bytes) -> None:
        """Remove every chunk file of a blob."""
        shutil.rmtree(self._tenant(tenant) / "chunks" / blob.hex(), ignore_errors=True)

    def remove_blob(self, tenant: uuid.UUID, blob: bytes) -> None:
        """Remove a blob's complete file and its chunks."""
        self.blob_path(tenant, blob).unlink(missing_ok=True)
        self.remove_chunks(tenant, blob)

    def remove_tenant(self, tenant: uuid.UUID) -> None:
        """Remove everything a tenant stored."""
        shutil.rmtree(self._tenant(tenant), ignore_errors=True)

    def clear_temp(self, tenant: uuid.UUID, before: float) -> None:
        """Remove temporary files a crashed write left behind, last changed before `before`."""
        directory = self._tenant(tenant) / "tmp"
        if directory.exists():
            for path in directory.iterdir():
                if path.stat().st_mtime < before:
                    path.unlink(missing_ok=True)

    def tenants(self) -> Iterator[uuid.UUID]:
        """Every tenant directory on the volume."""
        if not self.root.exists():
            return
        for entry in self.root.iterdir():
            try:
                yield uuid.UUID(entry.name)
            except ValueError:
                continue
