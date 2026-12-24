"""Loading a whole archive into an empty tenant (migration)."""

from __future__ import annotations

import uuid
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import exists, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from inkluse_vault.access import ConfigDep, DbDep, ScopeDep
from inkluse_vault.archive import Archive, read_archive
from inkluse_vault.blobs import BlobStore
from inkluse_vault.format import Refused
from inkluse_vault.format.records import Kind
from inkluse_vault.models import BLOB_ORDER, Blob, StoredRecord, StoredStatement, Stream, Tenant
from inkluse_vault.routes.body import save_body
from inkluse_vault.schemas import TenantSummary
from inkluse_vault.store import charge, insert_records, lock_tenant, summary

router = APIRouter(tags=["records"])

# The folder vault layout names no blob's device; imported blobs carry this one.
UNKNOWN_DEVICE = bytes(16)


async def _stores_anything(session: AsyncSession, pk: uuid.UUID) -> bool:
    """Whether a tenant stores a statement, a record or a blob."""
    found = await session.scalar(
        select(
            or_(
                exists().where(StoredStatement.tenant_pk == pk),
                exists().where(StoredRecord.tenant_pk == pk),
                exists().where(Blob.tenant_pk == pk),
            )
        )
    )
    return bool(found)


def _copy_blobs(store: BlobStore, tenant: uuid.UUID, source: Path, archive: Archive) -> list[Path]:
    """
    Copy each blob's bytes out of the archive file into its own temporary file; when one
    copy fails, the ones made before it are removed.
    """
    copies: list[Path] = []
    try:
        for blob in archive.blobs:
            copies.append(store.copy_temp(tenant, source, blob.offset, blob.size))
    except BaseException:
        for copy in copies:
            store.discard(copy)
        raise
    return copies


@router.post(
    "/api/v1/tenants/{tenant}/import",
    operation_id="importTenant",
    status_code=201,
    response_model=TenantSummary,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/x-tar": {"schema": {"type": "string", "format": "binary"}}},
        }
    },
)
async def import_tenant(
    request: Request, scope: ScopeDep, db: DbDep, config: ConfigDep
) -> TenantSummary:
    """
    Load a folder vault archive into a tenant that stores nothing yet (admin).
    Nothing is stored unless all of it verifies.
    """
    scope.require_admin()
    async with db.transaction() as session:
        tenant = await session.get(Tenant, scope.pk)
        if tenant is None:
            raise Refused("tenant_not_found", "the tenant no longer exists", 404)
        if await _stores_anything(session, scope.pk):
            raise Refused("tenant_not_empty", "only an empty tenant accepts an import", 409)
        room = tenant.quota_bytes - tenant.used_bytes
    store: BlobStore = request.app.state.blobs
    upload = store.root / str(scope.pk) / "tmp" / f"import-{uuid.uuid4().hex}"
    copies: list[Path] = []
    try:
        size = await save_body(request, upload, config.limits.max_import_bytes)
        if size > room:
            raise Refused("quota_exceeded", "the archive is larger than the quota allows", 507)
        archive = await run_in_threadpool(
            read_archive, upload, scope.owner_anchor, scope.tenant_id, scope.owner
        )
        copies = await run_in_threadpool(_copy_blobs, store, scope.pk, upload, archive)
        async with db.transaction() as session:
            tenant = await lock_tenant(session, scope.pk)
            if await _stores_anything(session, scope.pk):
                raise Refused("tenant_not_empty", "only an empty tenant accepts an import", 409)
            charge(tenant, archive.size)
            await _store(session, scope.pk, archive)
            for blob, copy in zip(archive.blobs, copies, strict=True):
                store.place(copy, store.blob_path(scope.pk, blob.blob_id))
            copies = []
            return await summary(session, tenant)
    finally:
        store.discard(upload)
        for copy in copies:
            store.discard(copy)


async def _store(session: AsyncSession, pk: uuid.UUID, archive: Archive) -> None:
    """Insert everything a verified archive holds."""
    for statement in archive.statements:
        session.add(
            StoredStatement(
                tenant_pk=pk,
                statement_class=statement.statement_class,
                name=statement.name,
                version=statement.version,
                body_hash=statement.body_hash,
                data=statement.data,
            )
        )
    for device, stream in archive.streams.items():
        if not stream.records or stream.head is None:
            continue
        ids = await insert_records(
            session,
            [
                {
                    "tenant_pk": pk,
                    "device": device,
                    "gen": r.header.gen,
                    "epoch": r.header.epoch,
                    "seq": r.header.seq,
                    "kind": int(r.header.kind),
                    "header": r.header.raw,
                    "body_hash": r.body_hash,
                    "rh": r.rh,
                    "size": len(r.data),
                    "data": None if r.tombstone else r.data,
                }
                for r in stream.records
            ],
        )
        head = stream.head
        row = Stream(
            tenant_pk=pk,
            device=device,
            gen=head.gen,
            epoch=head.epoch,
            next_seq=head.next_seq,
            final=head.final,
            t=head.t,
            u_prev=head.u_prev,
            last_rh=head.last_rh,
            stored_bytes=sum(len(r.data) for r in stream.records),
        )
        for record, record_id in zip(stream.records, ids, strict=True):
            if record.header.kind == Kind.MARK:
                row.newest_mark_id = record_id
            elif record.header.kind == Kind.SEAL:
                row.newest_seal_id = record_id
        session.add(row)
    for blob in archive.blobs:
        session.add(
            Blob(
                tenant_pk=pk,
                blob_id=blob.blob_id,
                device=UNKNOWN_DEVICE,
                complete_seq=await session.scalar(BLOB_ORDER.next_value()),
                size=blob.size,
                chunk_count=blob.chunk_count,
                ciphertext_hash=blob.ciphertext_hash,
            )
        )
