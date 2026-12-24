"""The caller's own sign-ins, and the operator's routes."""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Path, Request, Response
from sqlalchemy import ColumnElement, delete, select, update

from inkluse_vault.access import OWNER_ANCHOR_PATTERN, CallerDep, DbDep, OperatorDep
from inkluse_vault.auth.sign_ins import SignInRegistry
from inkluse_vault.format import Refused
from inkluse_vault.models import Invite, SignIn, Tenant
from inkluse_vault.schemas import (
    AdminTenant,
    AdminTenants,
    CreateInvite,
    InviteOut,
    InviteRow,
    Invites,
    SignInOut,
    SignIns,
    UpdateQuota,
    from_ms,
    ms,
)

router = APIRouter()

# Random bytes of an invite code.
_INVITE_BYTES = 32


@router.get(
    "/api/v1/me/sign-ins", operation_id="listSignIns", response_model=SignIns, tags=["sign-ins"]
)
async def list_sign_ins(db: DbDep, who: CallerDep) -> SignIns:
    """The caller's sign-ins."""
    async with db.transaction() as session:
        rows = await session.scalars(
            select(SignIn).where(SignIn.subject == who.subject).order_by(SignIn.created_at)
        )
        return SignIns(
            sign_ins=[
                SignInOut(
                    id=str(row.id),
                    kind=row.kind,
                    device_name=row.device_name,
                    created_at=ms(row.created_at),
                    last_seen_at=ms(row.last_seen_at),
                    revoked=row.revoked_at is not None,
                    current=row.id == who.sign_in_id,
                )
                for row in rows
            ]
        )


@router.post(
    "/api/v1/me/sign-ins/{sign_in}/revoke",
    operation_id="revokeSignIn",
    status_code=204,
    tags=["sign-ins"],
)
async def revoke_sign_in(
    sign_in: Annotated[str, Path()], request: Request, db: DbDep, who: CallerDep
) -> Response:
    """Revoke one of the caller's sign-ins, or `current` for the calling one."""
    if sign_in == "current":
        target = who.sign_in_id
    else:
        try:
            target = uuid.UUID(sign_in)
        except ValueError as exc:
            raise Refused("sign_in_not_found", "no such sign-in", 404) from exc
    async with db.transaction() as session:
        result = await session.execute(
            update(SignIn)
            .where(SignIn.id == target, SignIn.subject == who.subject)
            .values(revoked_at=datetime.now(UTC))
            .returning(SignIn.id)
        )
        if result.scalar_one_or_none() is None:
            raise Refused("sign_in_not_found", "no such sign-in", 404)
    registry: SignInRegistry = request.app.state.sign_ins
    registry.forget()
    return Response(status_code=204)


@router.post(
    "/api/v1/admin/invites",
    operation_id="createInvite",
    status_code=201,
    response_model=InviteOut,
    tags=["operator"],
)
async def create_invite(body: CreateInvite, db: DbDep, who: OperatorDep) -> InviteOut:
    """Create an invite code for one new tenant; the code is shown only here."""
    expires = from_ms(body.expires_at)
    if expires <= datetime.now(UTC):
        raise Refused("invalid_request", "expires_at has passed", 400)
    code = secrets.token_urlsafe(_INVITE_BYTES)
    async with db.transaction() as session:
        session.add(
            Invite(
                code_hash=hashlib.sha256(code.encode()).digest(),
                quota_bytes=body.quota_bytes,
                expires_at=expires,
                note=body.note,
                created_by=who.subject,
            )
        )
    return InviteOut(code=code, expires_at=body.expires_at)


def _still_good() -> ColumnElement[bool]:
    """An invite that is neither used nor expired (a cancelled one has no row)."""
    return (Invite.used_at.is_(None)) & (Invite.expires_at > datetime.now(UTC))


@router.get(
    "/api/v1/admin/invites",
    operation_id="adminListInvites",
    response_model=Invites,
    response_model_exclude_none=True,
    tags=["operator"],
)
async def admin_list_invites(db: DbDep, who: OperatorDep) -> Invites:
    """The invites that can still be used, oldest first; never a code."""
    async with db.transaction() as session:
        rows = await session.scalars(
            select(Invite).where(_still_good()).order_by(Invite.created_at, Invite.id)
        )
        return Invites(
            invites=[
                InviteRow(
                    id=str(row.id),
                    quota_bytes=row.quota_bytes,
                    created_at=ms(row.created_at),
                    expires_at=ms(row.expires_at),
                    note=row.note,
                )
                for row in rows
            ]
        )


@router.delete(
    "/api/v1/admin/invites/{invite}",
    operation_id="adminCancelInvite",
    status_code=204,
    tags=["operator"],
)
async def admin_cancel_invite(
    invite: Annotated[str, Path()], db: DbDep, who: OperatorDep
) -> Response:
    """Cancel an invite that can still be used: its row goes, so its code is unknown."""
    try:
        target = uuid.UUID(invite)
    except ValueError as exc:
        raise Refused("invite_not_found", "no such invite", 404) from exc
    async with db.transaction() as session:
        result = await session.execute(
            delete(Invite).where(Invite.id == target, _still_good()).returning(Invite.id)
        )
        if result.scalar_one_or_none() is None:
            raise Refused("invite_not_found", "no such invite", 404)
    return Response(status_code=204)


@router.get(
    "/api/v1/admin/tenants",
    operation_id="adminListTenants",
    response_model=AdminTenants,
    tags=["operator"],
)
async def admin_list_tenants(db: DbDep, who: OperatorDep) -> AdminTenants:
    """Every tenant with usage and quota."""
    async with db.transaction() as session:
        tenants = await session.scalars(select(Tenant).order_by(Tenant.created_at))
        return AdminTenants(
            tenants=[
                AdminTenant(
                    owner_anchor=t.owner_anchor.hex(),
                    tenant=t.tenant_id.hex(),
                    created_at=ms(t.created_at),
                    used_bytes=t.used_bytes,
                    quota_bytes=t.quota_bytes,
                )
                for t in tenants
            ]
        )


@router.patch(
    "/api/v1/admin/tenants/{tenant}",
    operation_id="adminUpdateTenant",
    status_code=204,
    tags=["operator"],
)
async def admin_update_tenant(
    tenant: Annotated[str, Path(pattern=OWNER_ANCHOR_PATTERN)],
    body: UpdateQuota,
    db: DbDep,
    who: OperatorDep,
) -> Response:
    """Change a tenant's quota."""
    async with db.transaction() as session:
        result = await session.execute(
            update(Tenant)
            .where(Tenant.owner_anchor == bytes.fromhex(tenant))
            .values(quota_bytes=body.quota_bytes)
            .returning(Tenant.pk)
        )
        if result.scalar_one_or_none() is None:
            raise Refused("tenant_not_found", "no such tenant", 404)
    return Response(status_code=204)
