"""JSON bodies of spec/api/openapi.yaml, and the conversions into them."""

from __future__ import annotations

from datetime import UTC, datetime

from pydantic import BaseModel, Field

from inkluse_vault.access import ID_PATTERN, OWNER_ANCHOR_PATTERN, ROLE_PATTERN
from inkluse_vault.format import Refused
from inkluse_vault.format.primitives import b64url_decode, b64url_encode
from inkluse_vault.format.stream import StreamHead

BYTES_PATTERN = "^[A-Za-z0-9_-]*$"


def ms(moment: datetime) -> int:
    """A time as milliseconds since the Unix epoch."""
    return int(moment.timestamp() * 1000)


def from_ms(value: int) -> datetime:
    """Milliseconds since the Unix epoch as an aware time."""
    return datetime.fromtimestamp(value / 1000, tz=UTC)


def b64(data: bytes) -> str:
    """base64url without padding."""
    return b64url_encode(data)


def unb64(text: str, field: str) -> bytes:
    """
    Decode a base64url field of a request.

    Raises:
        Refused: 400 invalid_request
    """
    try:
        return b64url_decode(text)
    except ValueError as exc:
        raise Refused("invalid_request", f"{field} is not canonical base64url", 400) from exc


class Error(BaseModel):
    """Every refusal's body."""

    error: str
    detail: str | None = None


class StreamHeadOut(BaseModel):
    """Where a device's stored stream ends; all fields null before its first batch."""

    gen: int | None
    epoch: int | None
    next_seq: int | None
    final: bool | None
    t: str | None = Field(pattern=BYTES_PATTERN)

    @classmethod
    def of(cls, head: StreamHead | None) -> StreamHeadOut:
        """The JSON form of a head."""
        if head is None:
            return cls(gen=None, epoch=None, next_seq=None, final=None, t=None)
        return cls(
            gen=head.gen, epoch=head.epoch, next_seq=head.next_seq, final=head.final, t=b64(head.t)
        )


class StreamSummary(BaseModel):
    """One stream of a tenant summary."""

    device: str = Field(pattern=ID_PATTERN)
    stored_bytes: int
    head: StreamHeadOut
    newest_mark: str | None = Field(default=None, pattern=BYTES_PATTERN)
    newest_seal: str | None = Field(default=None, pattern=BYTES_PATTERN)
    newest_open: str | None = Field(default=None, pattern=BYTES_PATTERN)


class TenantSummary(BaseModel):
    """Usage, quota, and per stream its head and newest mark, seal and open."""

    tenant: str = Field(pattern=ID_PATTERN)
    owner_anchor: str = Field(pattern=OWNER_ANCHOR_PATTERN)
    created_at: int
    used_bytes: int
    quota_bytes: int
    has_directory: bool
    redactions: int
    streams: list[StreamSummary]


class KeySetIn(BaseModel):
    """Three public keys, base64url."""

    ed25519: str = Field(pattern=BYTES_PATTERN)
    slh_dsa_sha2_192s: str = Field(pattern=BYTES_PATTERN)
    slh_dsa_shake_192s: str = Field(pattern=BYTES_PATTERN)


class CreateTenant(BaseModel):
    """Create a tenant with an invite code, or as an operator without one."""

    invite_code: str | None = None
    owner_keys: KeySetIn
    claim: str = Field(pattern=BYTES_PATTERN)


class Membership(BaseModel):
    """One tenant the caller reaches, and its role there."""

    owner_anchor: str = Field(pattern=OWNER_ANCHOR_PATTERN)
    tenant: str = Field(pattern=ID_PATTERN)
    created_at: int
    role: str = Field(pattern=ROLE_PATTERN)


class Memberships(BaseModel):
    """Tenants the caller reaches."""

    tenants: list[Membership]


class MemberOut(BaseModel):
    """A member of a tenant."""

    id: str
    subject: str
    role: str = Field(pattern=ROLE_PATTERN)
    added_at: int


class Members(BaseModel):
    """Members of a tenant."""

    members: list[MemberOut]


class AddMember(BaseModel):
    """Attach a subject with a role."""

    subject: str = Field(min_length=1)
    role: str = Field(pattern=ROLE_PATTERN)


class BlobInfo(BaseModel):
    """A complete blob."""

    blob: str = Field(pattern=ID_PATTERN)
    device: str = Field(pattern=ID_PATTERN)
    size: int
    ciphertext_hash: str = Field(pattern=BYTES_PATTERN)
    chunk_count: int


class BlobPage(BaseModel):
    """One page of the blob index."""

    blobs: list[BlobInfo]
    next_cursor: str


class ChunkStored(BaseModel):
    """The hash of a stored chunk."""

    chunk_hash: str = Field(pattern=BYTES_PATTERN)


class CompleteBlob(BaseModel):
    """Close an upload."""

    chunk_count: int = Field(ge=1, le=1048576)
    ciphertext_hash: str = Field(pattern=BYTES_PATTERN)


class StatementEntry(BaseModel):
    """The current version of one statement."""

    class_: str = Field(alias="class", serialization_alias="class")
    name: str
    version: int = Field(ge=1)


class StatementIndex(BaseModel):
    """The current version of every statement."""

    statements: list[StatementEntry]


class SignInOut(BaseModel):
    """One of the caller's sign-ins."""

    id: str
    kind: str
    device_name: str | None = None
    created_at: int
    last_seen_at: int
    revoked: bool
    current: bool | None = None


class SignIns(BaseModel):
    """The caller's sign-ins."""

    sign_ins: list[SignInOut]


class CreateInvite(BaseModel):
    """Create an invite code for one new tenant."""

    quota_bytes: int = Field(ge=0)
    expires_at: int
    note: str | None = Field(default=None, max_length=200)


class InviteOut(BaseModel):
    """A new invite code, shown only once."""

    code: str
    expires_at: int


class InviteRow(BaseModel):
    """An invite that can still be used, as the operator lists it."""

    id: str
    quota_bytes: int
    created_at: int
    expires_at: int
    note: str | None = None


class Invites(BaseModel):
    """The invites that can still be used."""

    invites: list[InviteRow]


class AdminTenant(BaseModel):
    """A tenant as the operator sees it."""

    owner_anchor: str = Field(pattern=OWNER_ANCHOR_PATTERN)
    tenant: str = Field(pattern=ID_PATTERN)
    created_at: int
    used_bytes: int
    quota_bytes: int


class AdminTenants(BaseModel):
    """Every tenant."""

    tenants: list[AdminTenant]


class UpdateQuota(BaseModel):
    """Change a tenant's quota."""

    quota_bytes: int = Field(ge=0)


class Health(BaseModel):
    """Liveness."""

    status: str


class AuthConfigOut(BaseModel):
    """What a native client needs to sign in."""

    issuer: str
    client_id: str
    scopes: str
    sign_in_days: int | None = None
