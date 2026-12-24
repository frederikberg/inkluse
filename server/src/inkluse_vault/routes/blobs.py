"""Blobs: write-once chunk upload, completion against the ciphertext hash, reads."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Header, Path, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import delete, select

from inkluse_vault.access import (
    ID_PATTERN,
    BlobParam,
    ConfigDep,
    DbDep,
    ScopeDep,
    forbidden,
    hex_id,
)
from inkluse_vault.blobs import BlobStore
from inkluse_vault.format import Refused
from inkluse_vault.format.primitives import H2_SIZE, h2
from inkluse_vault.format.stream import active_device
from inkluse_vault.models import BLOB_ORDER, Blob, BlobChunk
from inkluse_vault.routes.body import read_body
from inkluse_vault.routes.records import AfterQuery, LimitQuery, page_size, parse_cursor
from inkluse_vault.schemas import BlobInfo, BlobPage, ChunkStored, CompleteBlob, b64, unb64
from inkluse_vault.store import charge, directory, lock_tenant

router = APIRouter(tags=["blobs"])

CHUNK_SIZE = 2**20 + 32
MAX_CHUNKS = 2**20
# A sealed chunk is its plaintext plus two 16-byte tags, and never empty.
MIN_CHUNK_SIZE = 33


def _info(blob: Blob) -> BlobInfo:
    """The API form of a complete blob."""
    assert blob.ciphertext_hash is not None and blob.chunk_count is not None
    return BlobInfo(
        blob=blob.blob_id.hex(),
        device=blob.device.hex(),
        size=blob.size,
        ciphertext_hash=b64(blob.ciphertext_hash),
        chunk_count=blob.chunk_count,
    )


def _store(request: Request) -> BlobStore:
    """The application's blob volume."""
    store: BlobStore = request.app.state.blobs
    return store


@router.get("/api/v1/tenants/{tenant}/blobs", operation_id="listBlobs", response_model=BlobPage)
async def list_blobs(
    scope: ScopeDep,
    db: DbDep,
    config: ConfigDep,
    after: AfterQuery = None,
    limit: LimitQuery = None,
) -> BlobPage:
    """Index of complete blobs after a cursor."""
    cursor = parse_cursor(after)
    size = page_size(limit, config.limits.default_page_size, config.limits.max_page_size)
    async with db.transaction() as session:
        blobs = (
            await session.scalars(
                select(Blob)
                .where(Blob.tenant_pk == scope.pk, Blob.complete_seq > cursor)
                .order_by(Blob.complete_seq)
                .limit(size)
            )
        ).all()
    return BlobPage(
        blobs=[_info(b) for b in blobs],
        next_cursor=str(blobs[-1].complete_seq) if blobs else after or "",
    )


async def _complete_blob(db: DbDep, scope: ScopeDep, blob: str) -> Blob:
    """A complete blob of the scope's tenant, or 404."""
    async with db.transaction() as session:
        row = await session.get(Blob, (scope.pk, hex_id(blob)))
    if row is None or row.complete_seq is None:
        raise Refused("blob_not_found", "no complete blob with this id", 404)
    return row


@router.head("/api/v1/tenants/{tenant}/blobs/{blob}", operation_id="headBlob")
async def head_blob(scope: ScopeDep, db: DbDep, blob: BlobParam) -> Response:
    """Whether a complete blob exists; Content-Length is its sealed size."""
    row = await _complete_blob(db, scope, blob)
    return Response(status_code=200, headers={"content-length": str(row.size)})


@router.get(
    "/api/v1/tenants/{tenant}/blobs/{blob}",
    operation_id="getBlob",
    response_class=FileResponse,
    responses={200: {"content": {"application/octet-stream": {}}}},
)
async def get_blob(
    request: Request,
    scope: ScopeDep,
    db: DbDep,
    blob: BlobParam,
    range: Annotated[str | None, Header(alias="Range")] = None,
) -> Response:
    """A complete blob's sealed bytes; a single `bytes=` Range answers 206 (the file
    response reads the header itself)."""
    row = await _complete_blob(db, scope, blob)
    return FileResponse(
        _store(request).blob_path(scope.pk, row.blob_id), media_type="application/octet-stream"
    )


IndexParam = Annotated[int, Path(ge=0)]


@router.put(
    "/api/v1/tenants/{tenant}/blobs/{blob}/chunks/{index}",
    operation_id="putBlobChunk",
    response_model=ChunkStored,
    responses={409: {"model": ChunkStored}},
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/octet-stream": {"schema": {"type": "string", "format": "binary"}}
            },
        }
    },
)
async def put_chunk(
    request: Request,
    scope: ScopeDep,
    db: DbDep,
    blob: BlobParam,
    index: IndexParam,
    device: Annotated[str | None, Query(pattern=ID_PATTERN)] = None,
) -> Response:
    """
    Store one sealed chunk, once. A blob belongs to the device its first chunk is
    uploaded for, `device` or the one the caller's writer role names, which must be
    active in the current directory; that device's writer and admins add the rest.
    """
    named = hex_id(device) if device is not None else scope.writer_device()
    if named is not None:
        scope.require_writer(named)
    elif not scope.is_admin:
        raise forbidden("writer or admin only")
    if index >= MAX_CHUNKS:
        raise Refused("invalid_request", f"a blob has at most {MAX_CHUNKS} chunks", 400)
    data = await read_body(request, CHUNK_SIZE)
    if len(data) < MIN_CHUNK_SIZE:
        raise Refused("invalid_request", "a sealed chunk is longer than its two tags", 400)
    blob_id = hex_id(blob)
    store = _store(request)
    async with db.transaction() as session:
        tenant = await lock_tenant(session, scope.pk)
        row = await session.get(Blob, (scope.pk, blob_id))
        if row is None:
            if named is None:
                raise Refused("invalid_request", "an admin names the device a blob is for", 400)
            active_device((await directory(session, scope.pk))[0], named)
            row = Blob(tenant_pk=scope.pk, blob_id=blob_id, device=named, size=0)
            session.add(row)
            await session.flush()
        else:
            scope.require_writer(row.device)
            if device is not None and named != row.device:
                raise Refused("device_mismatch", "the blob belongs to another device")
            if row.complete_seq is not None:
                raise Refused("blob_complete", "the blob is complete", 410)
        stored = await session.get(BlobChunk, (scope.pk, blob_id, index))
        if stored is not None:
            return JSONResponse(status_code=409, content={"chunk_hash": b64(stored.chunk_hash)})
        charge(tenant, len(data))
        chunk_hash = h2(data)
        temp = await run_in_threadpool(store.write_temp, scope.pk, data)
        store.place(temp, store.chunk_path(scope.pk, blob_id, index))
        session.add(
            BlobChunk(
                tenant_pk=scope.pk,
                blob_id=blob_id,
                index=index,
                size=len(data),
                chunk_hash=chunk_hash,
            )
        )
        row.size += len(data)
    return JSONResponse(status_code=200, content={"chunk_hash": b64(chunk_hash)})


@router.post(
    "/api/v1/tenants/{tenant}/blobs/{blob}/complete",
    operation_id="completeBlob",
    response_model=BlobInfo,
)
async def complete_blob(
    body: CompleteBlob, request: Request, scope: ScopeDep, db: DbDep, blob: BlobParam
) -> BlobInfo:
    """
    Close an upload once chunks 0..chunk_count-1 are stored, every one but the last
    exactly 1 MiB + 32 bytes, and their concatenation hashes to ciphertext_hash.
    """
    if scope.writer_device() is None and not scope.is_admin:
        raise forbidden("writer or admin only")
    expected = unb64(body.ciphertext_hash, "ciphertext_hash")
    if len(expected) != H2_SIZE:
        raise Refused("invalid_request", "ciphertext_hash is 128 bytes", 400)
    blob_id = hex_id(blob)
    store = _store(request)
    async with db.transaction() as session:
        await lock_tenant(session, scope.pk)
        row = await session.get(Blob, (scope.pk, blob_id))
        if row is None:
            raise Refused("chunk_missing", "no chunk of this blob is stored", 422)
        scope.require_writer(row.device)
        if row.complete_seq is not None:
            if row.ciphertext_hash != expected or row.chunk_count != body.chunk_count:
                raise Refused("hash_mismatch", "the blob is complete with another hash", 422)
            return _info(row)
        chunks = (
            await session.execute(
                select(BlobChunk.index, BlobChunk.size)
                .where(BlobChunk.tenant_pk == scope.pk, BlobChunk.blob_id == blob_id)
                .order_by(BlobChunk.index)
            )
        ).all()
        sizes = [chunk.size for chunk in chunks]
        if [chunk.index for chunk in chunks] != list(range(body.chunk_count)):
            raise Refused("chunk_missing", "chunks 0..chunk_count-1 and no others are stored")
        if any(size != CHUNK_SIZE for size in sizes[:-1]):
            raise Refused("chunk_size", "every chunk but the last is 1 MiB + 32 bytes")
        temp, digest, size = await run_in_threadpool(
            store.assemble, scope.pk, blob_id, body.chunk_count
        )
        if digest != expected:
            store.discard(temp)
            raise Refused("hash_mismatch", "the stored bytes do not hash to ciphertext_hash")
        store.place(temp, store.blob_path(scope.pk, blob_id))
        await session.execute(
            delete(BlobChunk).where(BlobChunk.tenant_pk == scope.pk, BlobChunk.blob_id == blob_id)
        )
        row.complete_seq = await session.scalar(BLOB_ORDER.next_value())
        row.chunk_count = body.chunk_count
        row.ciphertext_hash = digest
        row.size = size
    store.remove_chunks(scope.pk, blob_id)
    return _info(row)
