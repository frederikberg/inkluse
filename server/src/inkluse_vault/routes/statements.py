"""Owner-signed statements: directory, redaction, purge."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated

from fastapi import APIRouter, Path, Query, Request, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from inkluse_vault.access import ConfigDep, DbDep, ScopeDep
from inkluse_vault.blobs import BlobStore
from inkluse_vault.format import Refused
from inkluse_vault.format.records import TOMBSTONE_SIZE, Kind
from inkluse_vault.format.statements import (
    check_directory,
    check_purge,
    check_redaction_name,
    parse_redaction,
    parse_statement,
    verify_owner_signature,
)
from inkluse_vault.models import Blob, SeenNonce, StoredRecord, StoredStatement, Tenant
from inkluse_vault.routes.body import read_body
from inkluse_vault.routes.tenants import now_ms
from inkluse_vault.schemas import StatementEntry, StatementIndex
from inkluse_vault.store import charge, current_statement, lock_tenant, redaction_count

router = APIRouter(tags=["statements"])

PROTOBUF = "application/x-protobuf"


class StatementClass(StrEnum):
    """The classes a vault stores."""

    directory = "directory"
    redaction = "redaction"
    purge = "purge"


NameParam = Annotated[str, Path(pattern="^[a-z0-9-]{1,64}$")]


@router.get(
    "/api/v1/tenants/{tenant}/statements",
    operation_id="listStatements",
    response_model=StatementIndex,
    response_model_by_alias=True,
)
async def list_statements(
    scope: ScopeDep,
    db: DbDep,
    statement_class: Annotated[StatementClass | None, Query(alias="class")] = None,
) -> StatementIndex:
    """The current version of every statement, optionally of one class."""
    async with db.transaction() as session:
        query = (
            select(
                StoredStatement.statement_class,
                StoredStatement.name,
                StoredStatement.version,
            )
            .where(StoredStatement.tenant_pk == scope.pk)
            .distinct(StoredStatement.statement_class, StoredStatement.name)
            .order_by(
                StoredStatement.statement_class,
                StoredStatement.name,
                StoredStatement.version.desc(),
            )
        )
        if statement_class is not None:
            query = query.where(StoredStatement.statement_class == statement_class.value)
        rows = (await session.execute(query)).all()
    return StatementIndex(
        statements=[
            StatementEntry.model_validate(
                {"class": r.statement_class, "name": r.name, "version": r.version}
            )
            for r in rows
        ]
    )


@router.get(
    "/api/v1/tenants/{tenant}/statements/{class}/{name}",
    operation_id="getStatement",
    response_class=Response,
    responses={200: {"content": {PROTOBUF: {}}}},
)
async def get_statement(
    scope: ScopeDep,
    db: DbDep,
    statement_class: Annotated[StatementClass, Path(alias="class")],
    name: NameParam,
    version: Annotated[int | None, Query(ge=1)] = None,
) -> Response:
    """A statement, exactly as stored."""
    async with db.transaction() as session:
        if version is None:
            stored = await current_statement(session, scope.pk, statement_class.value, name)
        else:
            stored = await session.get(
                StoredStatement, (scope.pk, statement_class.value, name, version)
            )
    if stored is None:
        raise Refused("statement_not_found", "no such statement", 404)
    return Response(content=stored.data, media_type=PROTOBUF)


async def _apply_redaction(session: AsyncSession, tenant: Tenant, body: bytes) -> list[bytes]:
    """
    Turn a redaction's targets into tombstones and delete its blobs' rows.

    Returns:
        The blob ids whose files are to be removed once the transaction commits

    Raises:
        Refused: 422 redaction_mismatch when a target names no stored entry or a body
            hash other than the stored one
    """
    redaction = parse_redaction(body)
    pk = tenant.pk
    freed = 0
    for target in redaction.targets:
        record = await session.scalar(
            select(StoredRecord)
            .where(
                StoredRecord.tenant_pk == pk,
                StoredRecord.device == target.device,
                StoredRecord.gen == target.gen,
                StoredRecord.epoch == target.epoch,
                StoredRecord.seq == target.seq,
            )
            .with_for_update()
        )
        if record is None or record.kind != Kind.ENTRY:
            raise Refused("redaction_mismatch", "a target names no stored entry")
        if record.body_hash != target.body_hash:
            raise Refused("redaction_mismatch", "a target's body hash differs from the stored one")
        if record.data is not None:
            record.data = None
            freed += record.size - TOMBSTONE_SIZE
    removed: list[bytes] = []
    for blob_id in redaction.blob_ids:
        blob = await session.get(Blob, (pk, blob_id))
        if blob is not None:
            freed += blob.size
            await session.delete(blob)
            removed.append(blob_id)
    tenant.used_bytes -= freed
    return removed


@router.put(
    "/api/v1/tenants/{tenant}/statements/{class}/{name}",
    operation_id="putStatement",
    status_code=201,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {PROTOBUF: {"schema": {"type": "string", "format": "binary"}}},
        }
    },
)
async def put_statement(
    request: Request,
    scope: ScopeDep,
    db: DbDep,
    config: ConfigDep,
    statement_class: Annotated[StatementClass, Path(alias="class")],
    name: NameParam,
) -> Response:
    """
    Store the next version of a statement (admin), after checking its envelope, its
    version step and the owner's Ed25519 signature. A redaction is applied at once.
    """
    scope.require_admin()
    data = await read_body(request, config.limits.max_statement_bytes)
    statement = parse_statement(data)
    if (
        statement.tenant != scope.tenant_id
        or statement.statement_class != statement_class.value
        or statement.name != name
    ):
        raise Refused("statement_mismatch", "tenant, class and name must match the path", 400)
    if statement_class != StatementClass.redaction and name != "main":
        raise Refused(
            "statement_mismatch", f"{statement_class.value} statements are named main", 400
        )

    removed: list[bytes] = []
    async with db.transaction() as session:
        tenant = await lock_tenant(session, scope.pk)
        current = await current_statement(session, scope.pk, statement_class.value, name)
        if statement_class == StatementClass.redaction:
            check_redaction_name(name, statement.version, await redaction_count(session, scope.pk))
        else:
            expected = 1 if current is None else current.version + 1
            if statement.version != expected or (
                statement_class == StatementClass.purge and expected != 1
            ):
                raise Refused("version_not_next", f"the next version is {expected}", 409)
        verify_owner_signature(statement, scope.owner)
        if statement_class == StatementClass.directory:
            previous = parse_statement(current.data).body if current else None
            check_directory(statement.body, scope.owner, previous)
        elif statement_class == StatementClass.purge:
            nonce = check_purge(
                statement.body,
                config.vault.base_url,
                now_ms(),
                int(config.limits.clock_skew_seconds * 1000),
            )
            if await session.get(SeenNonce, ("purge", nonce)) is not None:
                raise Refused("purge_invalid", "the purge's nonce has been used")
        else:
            removed = await _apply_redaction(session, tenant, statement.body)
        charge(tenant, len(data))
        session.add(
            StoredStatement(
                tenant_pk=scope.pk,
                statement_class=statement_class.value,
                name=name,
                version=statement.version,
                body_hash=statement.body_hash,
                data=data,
            )
        )
    store: BlobStore = request.app.state.blobs
    for blob_id in removed:
        store.remove_blob(scope.pk, blob_id)
    return Response(status_code=201)
