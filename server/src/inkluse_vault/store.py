"""Reads and writes several routes share, each inside the caller's transaction."""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from typing import Any

from sqlalchemy import func, insert, select
from sqlalchemy.ext.asyncio import AsyncSession

from inkluse_vault.format import Refused
from inkluse_vault.format.statements import DirectoryView, directory_view, parse_statement
from inkluse_vault.format.stream import StreamHead
from inkluse_vault.models import StoredRecord, StoredStatement, Stream, Tenant
from inkluse_vault.schemas import StreamHeadOut, StreamSummary, TenantSummary, b64, ms

# Postgres takes at most 32767 bind parameters in one statement.
MAX_BIND_PARAMETERS = 32767


async def insert_records(session: AsyncSession, rows: Sequence[Mapping[str, Any]]) -> list[int]:
    """
    Insert stored records, as many rows per statement as the bind-parameter limit allows;
    the statements run in the caller's transaction, so the rows land as a whole or not at all.

    Returns:
        The new ids, in the order of `rows`
    """
    per_statement = MAX_BIND_PARAMETERS // len(rows[0])
    ids: list[int] = []
    for start in range(0, len(rows), per_statement):
        ids += await session.scalars(
            insert(StoredRecord)
            .values(list(rows[start : start + per_statement]))
            .returning(StoredRecord.id)
        )
    return ids


async def lock_tenant(session: AsyncSession, pk: uuid.UUID) -> Tenant:
    """
    The tenant row, locked until the transaction ends. Every write that changes
    what a tenant stores takes this lock first, so ingest order, versions and usage
    are decided one write at a time per tenant.

    Raises:
        Refused: 404 when the tenant has been deleted meanwhile
    """
    tenant = await session.scalar(select(Tenant).where(Tenant.pk == pk).with_for_update())
    if tenant is None:
        raise Refused("tenant_not_found", "the tenant no longer exists", 404)
    return tenant


def charge(tenant: Tenant, size: int) -> None:
    """
    Add bytes to a locked tenant's usage.

    Raises:
        Refused: 507 quota_exceeded, changing nothing
    """
    if size > 0 and tenant.used_bytes + size > tenant.quota_bytes:
        raise Refused("quota_exceeded", f"{size} bytes more would exceed the quota", 507)
    tenant.used_bytes += size


def head_of(stream: Stream | None) -> StreamHead | None:
    """The format layer's head of a stored stream row."""
    if stream is None:
        return None
    return StreamHead(
        gen=stream.gen,
        epoch=stream.epoch,
        next_seq=stream.next_seq,
        final=stream.final,
        t=stream.t,
        u_prev=stream.u_prev,
        last_rh=stream.last_rh,
    )


async def current_statement(
    session: AsyncSession, pk: uuid.UUID, statement_class: str, name: str
) -> StoredStatement | None:
    """The newest version of one statement."""
    return await session.scalar(
        select(StoredStatement)
        .where(
            StoredStatement.tenant_pk == pk,
            StoredStatement.statement_class == statement_class,
            StoredStatement.name == name,
        )
        .order_by(StoredStatement.version.desc())
        .limit(1)
    )


async def directory(
    session: AsyncSession, pk: uuid.UUID
) -> tuple[DirectoryView | None, dict[int, bytes]]:
    """The current directory and the body hash of every stored directory version."""
    rows = (
        await session.execute(
            select(StoredStatement.version, StoredStatement.body_hash).where(
                StoredStatement.tenant_pk == pk,
                StoredStatement.statement_class == "directory",
                StoredStatement.name == "main",
            )
        )
    ).all()
    pins = {row.version: row.body_hash for row in rows}
    if not pins:
        return None, pins
    stored = await current_statement(session, pk, "directory", "main")
    assert stored is not None
    return directory_view(parse_statement(stored.data).body), pins


async def redaction_count(session: AsyncSession, pk: uuid.UUID) -> int:
    """How many redaction statements a tenant stores."""
    count = await session.scalar(
        select(func.count()).where(
            StoredStatement.tenant_pk == pk, StoredStatement.statement_class == "redaction"
        )
    )
    return int(count or 0)


async def newest_open(session: AsyncSession, tenant: Tenant, stream: Stream) -> bytes | None:
    """The open record (seq 0) of a stream's newest epoch; None when it is redacted or absent."""
    return await session.scalar(
        select(StoredRecord.data).where(
            StoredRecord.tenant_pk == tenant.pk,
            StoredRecord.device == stream.device,
            StoredRecord.gen == stream.gen,
            StoredRecord.epoch == stream.epoch,
            StoredRecord.seq == 0,
        )
    )


async def summary(session: AsyncSession, tenant: Tenant) -> TenantSummary:
    """The tenant summary of the API."""
    streams = (
        (
            await session.execute(
                select(Stream).where(Stream.tenant_pk == tenant.pk).order_by(Stream.device)
            )
        )
        .scalars()
        .all()
    )
    newest_ids = [i for s in streams for i in (s.newest_mark_id, s.newest_seal_id) if i is not None]
    newest: dict[int, bytes] = {}
    if newest_ids:
        rows = await session.execute(
            select(StoredRecord.id, StoredRecord.data).where(
                StoredRecord.tenant_pk == tenant.pk, StoredRecord.id.in_(newest_ids)
            )
        )
        newest = {row.id: row.data for row in rows if row.data is not None}
    opens = {s.device: await newest_open(session, tenant, s) for s in streams}
    has_directory = await current_statement(session, tenant.pk, "directory", "main") is not None
    return TenantSummary(
        tenant=tenant.tenant_id.hex(),
        owner_anchor=tenant.owner_anchor.hex(),
        created_at=ms(tenant.created_at),
        used_bytes=tenant.used_bytes,
        quota_bytes=tenant.quota_bytes,
        has_directory=has_directory,
        redactions=await redaction_count(session, tenant.pk),
        streams=[
            StreamSummary(
                device=s.device.hex(),
                stored_bytes=s.stored_bytes,
                head=StreamHeadOut.of(head_of(s)),
                newest_mark=b64(newest[s.newest_mark_id]) if s.newest_mark_id in newest else None,
                newest_seal=b64(newest[s.newest_seal_id]) if s.newest_seal_id in newest else None,
                newest_open=b64(opened) if (opened := opens[s.device]) is not None else None,
            )
            for s in streams
        ],
    )
