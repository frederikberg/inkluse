"""
What a caller may reach inside one tenant -- the one access check.

Every route under /api/v1/tenants/{tenant} takes a TenantScope through the
`tenant_scope` dependency: the tenant the caller is a member of, and the role it
holds there. A tenant that does not exist and one the caller is no member of are
the same 404, so a tenant's existence is not visible to strangers. Every query a
route makes filters on `scope.pk`; an id the client names (a device, a blob, a
member) is looked up inside that tenant, never across tenants.

Roles, one per subject and tenant: reader reads; writer:<device> also appends to
that device's stream and uploads its blobs; admin does everything in the tenant,
writing as any device among them. The routes that write accept only a device the
current directory lists as active (format.stream.active_device). A subject in
auth.operator_reader_subjects that is no member holds reader in every tenant whose
admins include an operator subject, decided per request from the configuration.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Path, Request
from sqlalchemy import ColumnElement, exists, select
from sqlalchemy.orm import aliased

from inkluse_vault.auth.gate import Caller, caller
from inkluse_vault.config import VaultConfig
from inkluse_vault.db import Database
from inkluse_vault.format import Refused
from inkluse_vault.format.statements import KeySet
from inkluse_vault.models import Member, Tenant

OWNER_ANCHOR_PATTERN = "^[0-9a-f]{128}$"
ID_PATTERN = "^[0-9a-f]{32}$"
ROLE_PATTERN = "^(reader|admin|writer:[0-9a-f]{32})$"
_ROLE_RE = re.compile(ROLE_PATTERN)

ADMIN = "admin"
READER = "reader"
WRITER_PREFIX = "writer:"


def valid_role(role: str) -> bool:
    """Whether a role string is one the API knows."""
    return _ROLE_RE.fullmatch(role) is not None


def forbidden(detail: str) -> Refused:
    """The refusal of a role that does not allow something."""
    return Refused("role_forbidden", detail, status=403)


@dataclass(frozen=True)
class TenantScope:
    """
    The tenant a request acts in and the caller's role there.

    Attributes:
        pk: The tenant's row; every query filters on it
        tenant_id: The 16-byte tenant id records and statements carry
        owner_anchor: The 64-byte owner anchor the API names the tenant by
        owner: The owner key set
        role: reader, writer:<device hex> or admin
        caller: The request's caller
    """

    pk: uuid.UUID
    tenant_id: bytes
    owner_anchor: bytes
    owner: KeySet
    role: str
    caller: Caller

    @property
    def is_admin(self) -> bool:
        """Whether the caller is the tenant's admin."""
        return self.role == ADMIN

    def require_admin(self) -> None:
        """Refuse (403) a caller who is not admin."""
        if not self.is_admin:
            raise forbidden("admin only")

    def writes_device(self, device: bytes) -> bool:
        """Whether the caller may write for a device: its writer, or admin."""
        return self.is_admin or self.role == WRITER_PREFIX + device.hex()

    def require_writer(self, device: bytes) -> None:
        """Refuse (403) a caller who is neither writer:<device> nor admin."""
        if not self.writes_device(device):
            raise forbidden("writer of this device or admin only")

    def writer_device(self) -> bytes | None:
        """The device a writer role names, or None."""
        if self.role.startswith(WRITER_PREFIX):
            return bytes.fromhex(self.role.removeprefix(WRITER_PREFIX))
        return None


def database(request: Request) -> Database:
    """The application's database (a FastAPI dependency)."""
    db: Database = request.app.state.db
    return db


def settings(request: Request) -> VaultConfig:
    """The application's configuration (a FastAPI dependency)."""
    config: VaultConfig = request.app.state.config
    return config


DbDep = Annotated[Database, Depends(database)]
ConfigDep = Annotated[VaultConfig, Depends(settings)]
CallerDep = Annotated[Caller, Depends(caller)]


def operator_admin(operators: frozenset[str]) -> ColumnElement[bool]:
    """
    Whether a tenant row has an admin among `operators`: the tenants an
    auth.operator_reader_subjects caller reads as reader.
    """
    admin = aliased(Member)
    return (
        exists()
        .where(admin.tenant_pk == Tenant.pk, admin.role == ADMIN, admin.subject.in_(operators))
        .correlate(Tenant)
    )


async def tenant_scope(
    tenant: Annotated[str, Path(pattern=OWNER_ANCHOR_PATTERN)],
    db: DbDep,
    config: ConfigDep,
    who: CallerDep,
) -> TenantScope:
    """
    The caller's scope in the tenant a path names: its membership's role, or reader
    when it is an operator reader subject and an operator is the tenant's admin.

    Raises:
        Refused: 404 tenant_not_found when the tenant does not exist or the caller
            reaches it by neither
    """
    anchor = bytes.fromhex(tenant)
    found: Tenant | None = None
    role = READER
    async with db.transaction() as session:
        row = (
            await session.execute(
                select(Tenant, Member.role)
                .join(Member, Member.tenant_pk == Tenant.pk)
                .where(Tenant.owner_anchor == anchor, Member.subject == who.subject)
            )
        ).one_or_none()
        if row is not None:
            found, role = row
        elif who.reads_operator_tenants:
            found = await session.scalar(
                select(Tenant).where(
                    Tenant.owner_anchor == anchor, operator_admin(config.auth.operators)
                )
            )
    if found is None:
        raise Refused("tenant_not_found", "no such tenant, or not visible to the caller", 404)
    return TenantScope(
        pk=found.pk,
        tenant_id=found.tenant_id,
        owner_anchor=found.owner_anchor,
        owner=KeySet(found.owner_ed25519, found.owner_slh_sha2, found.owner_slh_shake),
        role=role,
        caller=who,
    )


ScopeDep = Annotated[TenantScope, Depends(tenant_scope)]


def require_operator(who: CallerDep) -> Caller:
    """Refuse (403) a caller not listed in auth.operator_subjects."""
    if not who.is_operator:
        raise Refused("operator_only", "operator routes are for auth.operator_subjects", 403)
    return who


OperatorDep = Annotated[Caller, Depends(require_operator)]


def hex_id(value: str) -> bytes:
    """A 32-character lowercase hex id the path pattern already checked, as bytes."""
    return bytes.fromhex(value)


DeviceParam = Annotated[str, Path(pattern=ID_PATTERN)]
BlobParam = Annotated[str, Path(pattern=ID_PATTERN)]
