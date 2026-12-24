"""Record batches, stream heads and the ingest-ordered record listing."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from google.protobuf.message import DecodeError
from sqlalchemy import case, func, select, tuple_

from inkluse.v1 import api_pb2
from inkluse_vault.access import ID_PATTERN, ConfigDep, DbDep, DeviceParam, ScopeDep, hex_id
from inkluse_vault.format import Refused
from inkluse_vault.format.records import TOMBSTONE_SIZE, Kind
from inkluse_vault.format.stream import (
    BatchContext,
    accept_batch,
    is_behind,
    parse_batch,
    repeat_verdict,
)
from inkluse_vault.models import StoredRecord, Stream
from inkluse_vault.routes.body import read_body
from inkluse_vault.schemas import StreamHeadOut
from inkluse_vault.store import charge, directory, head_of, insert_records, lock_tenant

router = APIRouter(tags=["records"])

PROTOBUF = "application/x-protobuf"


def _head_response(status: int, head: StreamHeadOut) -> JSONResponse:
    """A StreamHead body with a status."""
    return JSONResponse(status_code=status, content=head.model_dump())


@router.post(
    "/api/v1/tenants/{tenant}/streams/{device}/batches",
    operation_id="appendBatch",
    response_model=StreamHeadOut,
    responses={409: {"model": StreamHeadOut}},
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {PROTOBUF: {"schema": {"type": "string", "format": "binary"}}},
        }
    },
)
async def append_batch(
    request: Request, scope: ScopeDep, db: DbDep, config: ConfigDep, device: DeviceParam
) -> Response:
    """
    Append one batch to a device's stream, as a whole or not at all. Both 200 and 409
    carry the stored head.
    """
    device_id = hex_id(device)
    scope.require_writer(device_id)
    data = await read_body(request, config.limits.max_batch_bytes)
    message = api_pb2.RecordBatch()
    try:
        message.ParseFromString(data)
    except DecodeError as exc:
        raise Refused("invalid_request", "the body is not a RecordBatch", 400) from exc
    batch = parse_batch(list(message.records), scope.tenant_id, device_id)

    async with db.transaction() as session:
        tenant = await lock_tenant(session, scope.pk)
        stream = await session.get(Stream, (scope.pk, device_id))
        head = head_of(stream)
        # A batch at stored positions is an exact repeat (matched by rh, which a
        # tombstone keeps) or other bytes there; one at positions never stored, such as
        # an earlier generation's next epoch, is judged like any other batch.
        if is_behind(head, batch[0]):
            positions = [r.header.position for r in batch]
            rows = await session.execute(
                select(StoredRecord.gen, StoredRecord.epoch, StoredRecord.seq, StoredRecord.rh)
                .where(StoredRecord.tenant_pk == scope.pk, StoredRecord.device == device_id)
                .where(
                    tuple_(StoredRecord.gen, StoredRecord.epoch, StoredRecord.seq).in_(positions)
                )
            )
            repeat = repeat_verdict(batch, {(row.gen, row.epoch, row.seq): row.rh for row in rows})
            if repeat is not None:
                return _head_response(200 if repeat else 409, StreamHeadOut.of(head))

        view, pins = await directory(session, scope.pk)
        first = batch[0].header
        epoch_bytes = await session.scalar(
            select(
                func.coalesce(
                    func.sum(
                        case((StoredRecord.data.is_(None), TOMBSTONE_SIZE), else_=StoredRecord.size)
                    ),
                    0,
                )
            ).where(
                StoredRecord.tenant_pk == scope.pk,
                StoredRecord.device == device_id,
                StoredRecord.gen == first.gen,
                StoredRecord.epoch == first.epoch,
            )
        )
        ctx = BatchContext(
            tenant=scope.tenant_id,
            device=device_id,
            directory=view,
            pins=pins,
            epoch_bytes=int(epoch_bytes or 0),
        )
        try:
            new_head = accept_batch(head, batch, ctx)
        except Refused as exc:
            if exc.status == 409:
                return _head_response(409, StreamHeadOut.of(head))
            raise
        size = sum(len(r.data) for r in batch)
        charge(tenant, size)
        ids = await insert_records(
            session,
            [
                {
                    "tenant_pk": scope.pk,
                    "device": device_id,
                    "gen": r.header.gen,
                    "epoch": r.header.epoch,
                    "seq": r.header.seq,
                    "kind": int(r.header.kind),
                    "header": r.header.raw,
                    "body_hash": r.body_hash,
                    "rh": r.rh,
                    "size": len(r.data),
                    "data": r.data,
                }
                for r in batch
            ],
        )
        if stream is None:
            stream = Stream(tenant_pk=scope.pk, device=device_id, stored_bytes=0)
            session.add(stream)
        stream.gen, stream.epoch, stream.next_seq = new_head.gen, new_head.epoch, new_head.next_seq
        stream.final, stream.t, stream.u_prev = new_head.final, new_head.t, new_head.u_prev
        stream.last_rh = new_head.last_rh
        stream.stored_bytes += size
        for record, record_id in zip(batch, ids, strict=True):
            if record.header.kind == Kind.MARK:
                stream.newest_mark_id = record_id
            elif record.header.kind == Kind.SEAL:
                stream.newest_seal_id = record_id
    return _head_response(200, StreamHeadOut.of(new_head))


@router.get(
    "/api/v1/tenants/{tenant}/streams/{device}/head",
    operation_id="getStreamHead",
    response_model=StreamHeadOut,
)
async def get_stream_head(scope: ScopeDep, db: DbDep, device: DeviceParam) -> StreamHeadOut:
    """Where a device's stored stream ends; all null before its first batch."""
    async with db.transaction() as session:
        stream = await session.get(Stream, (scope.pk, hex_id(device)))
        return StreamHeadOut.of(head_of(stream))


def parse_cursor(after: str | None) -> int:
    """
    The position an `after` cursor names; 0 for the start.

    Raises:
        Refused: 400 for a cursor this vault did not hand out
    """
    if not after:
        return 0
    if not after.isdigit() or len(after) > 19:
        raise Refused("invalid_request", "unknown cursor", 400)
    return int(after)


def page_size(limit: int | None, default: int, largest: int) -> int:
    """The page size a request asks for, within the configured largest."""
    return min(limit or default, largest)


AfterQuery = Annotated[str | None, Query()]
LimitQuery = Annotated[int | None, Query(ge=1, le=10000)]


@router.get(
    "/api/v1/tenants/{tenant}/records",
    operation_id="listRecords",
    response_class=Response,
    responses={200: {"content": {PROTOBUF: {}}}},
)
async def list_records(
    scope: ScopeDep,
    db: DbDep,
    config: ConfigDep,
    after: AfterQuery = None,
    limit: LimitQuery = None,
    not_device: Annotated[str | None, Query(pattern=ID_PATTERN)] = None,
) -> Response:
    """
    Every stored record of the tenant after a cursor, in ingest order; with
    `not_device`, without that device's records.
    """
    cursor = parse_cursor(after)
    where = [StoredRecord.tenant_pk == scope.pk, StoredRecord.id > cursor]
    if not_device is not None:
        where.append(StoredRecord.device != hex_id(not_device))
    size = page_size(limit, config.limits.default_page_size, config.limits.max_page_size)
    async with db.transaction() as session:
        rows = (
            await session.execute(
                select(
                    StoredRecord.id, StoredRecord.data, StoredRecord.header, StoredRecord.body_hash
                )
                .where(*where)
                .order_by(StoredRecord.id)
                .limit(size)
            )
        ).all()
    page = api_pb2.RecordPage(next_cursor=str(rows[-1].id) if rows else after or "")
    for row in rows:
        if row.data is None:
            page.records.add(
                tombstone=api_pb2.Tombstone(header=row.header, body_hash=row.body_hash)
            )
        else:
            page.records.add(record=row.data)
    return Response(content=page.SerializeToString(), media_type=PROTOBUF)
