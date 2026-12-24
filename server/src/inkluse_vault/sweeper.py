"""Removing what nobody completes or owns any more: expired uploads, purged tenants' files."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select

from inkluse_vault.blobs import BlobStore
from inkluse_vault.config import BlobsConfig
from inkluse_vault.db import Database
from inkluse_vault.models import Blob, Tenant

logger = logging.getLogger(__name__)


async def sweep(db: Database, store: BlobStore, retention: timedelta) -> int:
    """
    Delete uploads not completed within `retention`, the files of tenants that no
    longer exist, and temporary files older than `retention`.

    Returns:
        How many uploads were deleted
    """
    cutoff = datetime.now(UTC) - retention
    async with db.transaction() as session:
        expired = (
            await session.execute(
                select(Blob.tenant_pk, Blob.blob_id).where(
                    Blob.complete_seq.is_(None), Blob.created_at < cutoff
                )
            )
        ).all()
    for tenant_pk, blob_id in expired:
        async with db.transaction() as session:
            tenant = await session.scalar(
                select(Tenant).where(Tenant.pk == tenant_pk).with_for_update()
            )
            if tenant is None:
                continue
            blob = await session.get(Blob, (tenant_pk, blob_id))
            if blob is None or blob.complete_seq is not None:
                continue
            tenant.used_bytes -= blob.size
            await session.execute(
                delete(Blob).where(Blob.tenant_pk == tenant_pk, Blob.blob_id == blob_id)
            )
        store.remove_blob(tenant_pk, blob_id)
    # Directories are listed before the rows are read: a tenant's row is committed before
    # its directory exists, so a listed directory without a row belongs to a purged tenant.
    on_volume = list(store.tenants())
    async with db.transaction() as session:
        live = set((await session.scalars(select(Tenant.pk))).all())
    for tenant_pk in on_volume:
        if tenant_pk not in live:
            store.remove_tenant(tenant_pk)
        else:
            store.clear_temp(tenant_pk, cutoff.timestamp())
    return len(expired)


async def run_sweeper(db: Database, store: BlobStore, config: BlobsConfig) -> None:
    """Sweep every blobs.sweep_interval_seconds until cancelled; a failed sweep is logged
    and retried at the next interval."""
    retention = timedelta(days=config.incomplete_retention_days)
    while True:
        try:
            removed = await sweep(db, store, retention)
            if removed:
                logger.info("Deleted %d uploads not completed in time", removed)
        except Exception:
            logger.exception("The blob sweep failed")
        await asyncio.sleep(config.sweep_interval_seconds)
