"""
The vault's tables.

Every row a tenant owns carries `tenant_pk` with ON DELETE CASCADE, so deleting
the tenant row removes everything it stored except the blob files, which the
sweeper removes (blobs.py). Byte strings are stored as received; the vault
stores no key and no plaintext.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
    Index,
    Integer,
    LargeBinary,
    Sequence,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Declarative base of every table."""


def _tenant_fk() -> Mapped[uuid.UUID]:
    """The owning tenant, removed with it."""
    return mapped_column(ForeignKey("tenants.pk", ondelete="CASCADE"), index=True)


def _created() -> Mapped[datetime]:
    """When the row was written."""
    return mapped_column(DateTime(timezone=True), server_default=func.now())


class Tenant(Base):
    """One archive, keyed by its owner anchor."""

    __tablename__ = "tenants"

    pk: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    owner_anchor: Mapped[bytes] = mapped_column(LargeBinary, unique=True)
    tenant_id: Mapped[bytes] = mapped_column(LargeBinary)
    owner_ed25519: Mapped[bytes] = mapped_column(LargeBinary)
    owner_slh_sha2: Mapped[bytes] = mapped_column(LargeBinary)
    owner_slh_shake: Mapped[bytes] = mapped_column(LargeBinary)
    quota_bytes: Mapped[int] = mapped_column(BigInteger)
    used_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    created_at: Mapped[datetime] = _created()


class Member(Base):
    """A subject's role in a tenant: reader, writer:<device hex> or admin."""

    __tablename__ = "members"
    __table_args__ = (UniqueConstraint("tenant_pk", "subject"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    tenant_pk: Mapped[uuid.UUID] = _tenant_fk()
    subject: Mapped[str] = mapped_column(String, index=True)
    role: Mapped[str] = mapped_column(String)
    added_at: Mapped[datetime] = _created()


class Invite(Base):
    """An operator's invite for one new tenant; only the code's SHA-256 is kept."""

    __tablename__ = "invites"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    code_hash: Mapped[bytes] = mapped_column(LargeBinary, unique=True)
    quota_bytes: Mapped[int] = mapped_column(BigInteger)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    note: Mapped[str | None] = mapped_column(String)
    created_by: Mapped[str] = mapped_column(String)
    created_at: Mapped[datetime] = _created()
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SeenNonce(Base):
    """A claim or purge nonce, accepted once by this vault for good."""

    __tablename__ = "seen_nonces"

    kind: Mapped[str] = mapped_column(String, primary_key=True)
    nonce: Mapped[bytes] = mapped_column(LargeBinary, primary_key=True)
    seen_at: Mapped[datetime] = _created()


class SignIn(Base):
    """One sign-in of a subject: native, browser or machine (auth.py)."""

    __tablename__ = "sign_ins"
    __table_args__ = (UniqueConstraint("kind", "handle"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    kind: Mapped[str] = mapped_column(String)
    handle: Mapped[str] = mapped_column(String)
    subject: Mapped[str] = mapped_column(String, index=True)
    device_name: Mapped[str | None] = mapped_column(String)
    created_at: Mapped[datetime] = _created()
    last_seen_at: Mapped[datetime] = _created()
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Stream(Base):
    """The stored head of one device's stream (format/stream.py StreamHead)."""

    __tablename__ = "streams"

    tenant_pk: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.pk", ondelete="CASCADE"), primary_key=True
    )
    device: Mapped[bytes] = mapped_column(LargeBinary, primary_key=True)
    gen: Mapped[int] = mapped_column(BigInteger)
    epoch: Mapped[int] = mapped_column(BigInteger)
    next_seq: Mapped[int] = mapped_column(Integer)
    final: Mapped[bool] = mapped_column(Boolean)
    t: Mapped[bytes] = mapped_column(LargeBinary)
    u_prev: Mapped[bytes] = mapped_column(LargeBinary)
    last_rh: Mapped[bytes] = mapped_column(LargeBinary)
    stored_bytes: Mapped[int] = mapped_column(BigInteger)
    newest_mark_id: Mapped[int | None] = mapped_column(BigInteger)
    newest_seal_id: Mapped[int | None] = mapped_column(BigInteger)


class StoredRecord(Base):
    """
    One record. `id` is the ingest order readers page by; appends hold the
    tenant row's lock, so a tenant's ids grow in commit order. A redacted entry
    keeps its header, body hash and rh, and loses its bytes.
    """

    __tablename__ = "records"
    __table_args__ = (
        UniqueConstraint("tenant_pk", "device", "gen", "epoch", "seq"),
        Index("ix_records_tenant_pk_id", "tenant_pk", "id"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    tenant_pk: Mapped[uuid.UUID] = _tenant_fk()
    device: Mapped[bytes] = mapped_column(LargeBinary)
    gen: Mapped[int] = mapped_column(BigInteger)
    epoch: Mapped[int] = mapped_column(BigInteger)
    seq: Mapped[int] = mapped_column(Integer)
    kind: Mapped[int] = mapped_column(Integer)
    header: Mapped[bytes] = mapped_column(LargeBinary)
    body_hash: Mapped[bytes] = mapped_column(LargeBinary)
    rh: Mapped[bytes] = mapped_column(LargeBinary)
    size: Mapped[int] = mapped_column(Integer)
    data: Mapped[bytes | None] = mapped_column(LargeBinary)
    stored_at: Mapped[datetime] = _created()


class StoredStatement(Base):
    """One version of a statement, exactly as received."""

    __tablename__ = "statements"

    tenant_pk: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.pk", ondelete="CASCADE"), primary_key=True
    )
    statement_class: Mapped[str] = mapped_column(String, primary_key=True)
    name: Mapped[str] = mapped_column(String, primary_key=True)
    version: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    body_hash: Mapped[bytes] = mapped_column(LargeBinary)
    data: Mapped[bytes] = mapped_column(LargeBinary)
    stored_at: Mapped[datetime] = _created()


BLOB_ORDER = Sequence("blobs_complete_seq", metadata=Base.metadata)


class Blob(Base):
    """
    A blob upload; `complete_seq` is set on completion and is the order the
    blob index pages by (assigned under the tenant row's lock).
    """

    __tablename__ = "blobs"

    tenant_pk: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenants.pk", ondelete="CASCADE"), primary_key=True
    )
    blob_id: Mapped[bytes] = mapped_column(LargeBinary, primary_key=True)
    device: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = _created()
    complete_seq: Mapped[int | None] = mapped_column(BigInteger, unique=True)
    size: Mapped[int] = mapped_column(BigInteger, default=0)
    chunk_count: Mapped[int | None] = mapped_column(Integer)
    ciphertext_hash: Mapped[bytes | None] = mapped_column(LargeBinary)


class BlobChunk(Base):
    """One stored chunk of an incomplete blob, its bytes in a file (blobs.py)."""

    __tablename__ = "blob_chunks"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tenant_pk", "blob_id"], ["blobs.tenant_pk", "blobs.blob_id"], ondelete="CASCADE"
        ),
    )

    tenant_pk: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    blob_id: Mapped[bytes] = mapped_column(LargeBinary, primary_key=True)
    index: Mapped[int] = mapped_column(Integer, primary_key=True)
    size: Mapped[int] = mapped_column(Integer)
    chunk_hash: Mapped[bytes] = mapped_column(LargeBinary)
