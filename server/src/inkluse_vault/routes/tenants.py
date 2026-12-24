"""Tenants and their members."""

from __future__ import annotations

import hashlib
import time
import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Path, Request, Response
from sqlalchemy import ColumnElement, delete, func, or_, select
from sqlalchemy.exc import IntegrityError

from inkluse_vault.access import (
    ADMIN,
    READER,
    CallerDep,
    ConfigDep,
    DbDep,
    ScopeDep,
    operator_admin,
    valid_role,
)
from inkluse_vault.blobs import BlobStore
from inkluse_vault.format import Refused
from inkluse_vault.format.statements import (
    KeySet,
    check_claim,
    check_purge,
    owner_anchor,
    parse_statement,
    tenant_id,
)
from inkluse_vault.models import Invite, Member, SeenNonce, Tenant
from inkluse_vault.schemas import (
    AddMember,
    CreateTenant,
    MemberOut,
    Members,
    Membership,
    Memberships,
    TenantSummary,
    ms,
    unb64,
)
from inkluse_vault.store import current_statement, lock_tenant, summary

router = APIRouter(tags=["tenants"])


def now_ms() -> int:
    """The vault's clock, in milliseconds since the Unix epoch."""
    return time.time_ns() // 1_000_000


def invite_hash(code: str) -> bytes:
    """What the database keeps of an invite code."""
    return hashlib.sha256(code.encode()).digest()


@router.get("/api/v1/tenants", operation_id="listTenants", response_model=Memberships)
async def list_tenants(db: DbDep, config: ConfigDep, who: CallerDep) -> Memberships:
    """
    Tenants the caller is a member of, and for an operator reader subject the tenants
    of operators it reads as reader.
    """
    reached: ColumnElement[bool] = Member.role.is_not(None)
    if who.reads_operator_tenants:
        reached = or_(reached, operator_admin(config.auth.operators))
    query = (
        select(
            Tenant.owner_anchor,
            Tenant.tenant_id,
            Tenant.created_at,
            func.coalesce(Member.role, READER).label("role"),
        )
        .outerjoin(Member, (Member.tenant_pk == Tenant.pk) & (Member.subject == who.subject))
        .where(reached)
        .order_by(Tenant.created_at)
    )
    async with db.transaction() as session:
        rows = (await session.execute(query)).all()
        return Memberships(
            tenants=[
                Membership(
                    owner_anchor=r.owner_anchor.hex(),
                    tenant=r.tenant_id.hex(),
                    created_at=ms(r.created_at),
                    role=r.role,
                )
                for r in rows
            ]
        )


@router.post(
    "/api/v1/tenants", operation_id="createTenant", status_code=201, response_model=TenantSummary
)
async def create_tenant(
    body: CreateTenant, db: DbDep, config: ConfigDep, who: CallerDep
) -> TenantSummary:
    """
    Create a tenant with an owner-signed claim and an invite code, which an operator
    may leave out; the caller becomes its first admin.
    """
    owner = KeySet(
        unb64(body.owner_keys.ed25519, "owner_keys.ed25519"),
        unb64(body.owner_keys.slh_dsa_sha2_192s, "owner_keys.slh_dsa_sha2_192s"),
        unb64(body.owner_keys.slh_dsa_shake_192s, "owner_keys.slh_dsa_shake_192s"),
    )
    claim = unb64(body.claim, "claim")
    anchor = owner_anchor(owner)
    try:
        async with db.transaction() as session:
            invite = None
            if body.invite_code is not None:
                invite = await session.scalar(
                    select(Invite)
                    .where(Invite.code_hash == invite_hash(body.invite_code))
                    .with_for_update()
                )
                if (
                    invite is None
                    or invite.used_at is not None
                    or invite.expires_at <= datetime.now(UTC)
                ):
                    raise Refused("invite_invalid", "invite code unknown, used or expired", 403)
            elif not who.is_operator:
                raise Refused("invite_invalid", "an invite code is needed", 403)
            nonce = check_claim(
                claim, owner, config.vault.base_url, who.issuer, who.subject, now_ms()
            )
            if await session.scalar(select(Tenant.pk).where(Tenant.owner_anchor == anchor)):
                raise Refused("tenant_exists", "a tenant with this owner anchor exists", 409)
            if await session.get(SeenNonce, ("claim", nonce)) is not None:
                raise Refused("claim_invalid", "the claim's nonce has been used", 422)
            tenant = Tenant(
                owner_anchor=anchor,
                tenant_id=tenant_id(anchor),
                owner_ed25519=owner.ed25519,
                owner_slh_sha2=owner.slh_sha2,
                owner_slh_shake=owner.slh_shake,
                quota_bytes=(
                    config.auth.operator_quota_bytes if invite is None else invite.quota_bytes
                ),
                used_bytes=0,
            )
            session.add(tenant)
            await session.flush()
            session.add(Member(tenant_pk=tenant.pk, subject=who.subject, role=ADMIN))
            session.add(SeenNonce(kind="claim", nonce=nonce))
            if invite is not None:
                invite.used_at = func.now()
            await session.flush()
            await session.refresh(tenant)
            return await summary(session, tenant)
    except IntegrityError as exc:
        raise Refused("tenant_exists", "a tenant with this owner anchor exists", 409) from exc


@router.get("/api/v1/tenants/{tenant}", operation_id="getTenant", response_model=TenantSummary)
async def get_tenant(scope: ScopeDep, db: DbDep) -> TenantSummary:
    """Usage, quota, and per stream its head and newest mark and seal."""
    async with db.transaction() as session:
        tenant = await session.get(Tenant, scope.pk)
        if tenant is None:
            raise Refused("tenant_not_found", "the tenant no longer exists", 404)
        return await summary(session, tenant)


@router.delete("/api/v1/tenants/{tenant}", operation_id="purgeTenant", status_code=202)
async def purge_tenant(
    scope: ScopeDep, db: DbDep, config: ConfigDep, request: Request, tasks: BackgroundTasks
) -> Response:
    """
    Delete the tenant, once a stored purge/main statement names this vault, has not
    expired and its nonce is unused. Rows go at once; blob files in the background.
    """
    scope.require_admin()
    async with db.transaction() as session:
        await lock_tenant(session, scope.pk)
        stored = await current_statement(session, scope.pk, "purge", "main")
        if stored is None:
            raise Refused("purge_invalid", "no purge statement is stored", 409)
        try:
            nonce = check_purge(
                parse_statement(stored.data).body,
                config.vault.base_url,
                now_ms(),
                int(config.limits.clock_skew_seconds * 1000),
            )
        except Refused as exc:
            raise Refused("purge_invalid", exc.detail, 409) from exc
        if await session.get(SeenNonce, ("purge", nonce)) is not None:
            raise Refused("purge_invalid", "the purge's nonce has been used", 409)
        session.add(SeenNonce(kind="purge", nonce=nonce))
        await session.execute(delete(Tenant).where(Tenant.pk == scope.pk))
    store: BlobStore = request.app.state.blobs
    tasks.add_task(store.remove_tenant, scope.pk)
    return Response(status_code=202)


def _member_out(member: Member) -> MemberOut:
    """The API form of a member."""
    return MemberOut(
        id=str(member.id), subject=member.subject, role=member.role, added_at=ms(member.added_at)
    )


@router.get("/api/v1/tenants/{tenant}/members", operation_id="listMembers", response_model=Members)
async def list_members(scope: ScopeDep, db: DbDep) -> Members:
    """Members of the tenant (admin)."""
    scope.require_admin()
    async with db.transaction() as session:
        members = await session.scalars(
            select(Member).where(Member.tenant_pk == scope.pk).order_by(Member.added_at)
        )
        return Members(members=[_member_out(m) for m in members])


@router.post(
    "/api/v1/tenants/{tenant}/members",
    operation_id="addMember",
    status_code=201,
    response_model=MemberOut,
)
async def add_member(body: AddMember, scope: ScopeDep, db: DbDep) -> MemberOut:
    """Attach a subject with a role (admin)."""
    scope.require_admin()
    if not valid_role(body.role):
        raise Refused("invalid_request", "unknown role", 400)
    try:
        async with db.transaction() as session:
            member = Member(tenant_pk=scope.pk, subject=body.subject, role=body.role)
            session.add(member)
            await session.flush()
            await session.refresh(member)
            return _member_out(member)
    except IntegrityError as exc:
        raise Refused("member_exists", "the subject already has a role here", 409) from exc


@router.delete(
    "/api/v1/tenants/{tenant}/members/{member}", operation_id="removeMember", status_code=204
)
async def remove_member(member: Annotated[str, Path()], scope: ScopeDep, db: DbDep) -> Response:
    """Remove a membership (admin); the last admin stays."""
    scope.require_admin()
    try:
        member_id = uuid.UUID(member)
    except ValueError as exc:
        raise Refused("member_not_found", "no such member", 404) from exc
    async with db.transaction() as session:
        await lock_tenant(session, scope.pk)
        row = await session.scalar(
            select(Member).where(Member.tenant_pk == scope.pk, Member.id == member_id)
        )
        if row is None:
            raise Refused("member_not_found", "no such member", 404)
        if row.role == ADMIN:
            admins = await session.scalar(
                select(func.count()).where(Member.tenant_pk == scope.pk, Member.role == ADMIN)
            )
            if admins == 1:
                raise Refused("last_admin", "the last admin cannot be removed", 409)
        await session.delete(row)
    return Response(status_code=204)
