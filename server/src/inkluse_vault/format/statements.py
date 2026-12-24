"""Owner anchor and identifiers (§3.4), statements (§9), the claim and purge checks."""

from __future__ import annotations

import re
from dataclasses import dataclass

from google.protobuf.message import Message

from inkluse.v1 import common_pb2, statement_pb2
from inkluse_vault.format import Refused, ed25519
from inkluse_vault.format.messages import parse_canonical
from inkluse_vault.format.primitives import H2_SIZE, h2, h2t, label, u64
from inkluse_vault.format.records import TRIPLE_SIGNATURE_SIZE

SLH_PUBLIC_KEY_SIZE = 48
TENANT_ID_SIZE = 16
DEVICE_ID_SIZE = 16
BLOB_ID_SIZE = 16
NONCE_SIZE = 16
PURGE_MAX_WINDOW_MS = 7 * 24 * 3600 * 1000

CLASSES = ("directory", "redaction", "purge")
_NAME_RE = re.compile(r"^[a-z0-9-]{1,64}$")
_REDACTION_NAME_RE = re.compile(r"^[1-9][0-9]*$")


@dataclass(frozen=True)
class KeySet:
    """Three public keys of one signer (§2.6)."""

    ed25519: bytes
    slh_sha2: bytes
    slh_shake: bytes

    def __post_init__(self) -> None:
        """Refuse keys of the wrong size."""
        if (
            len(self.ed25519) != ed25519.PUBLIC_KEY_SIZE
            or len(self.slh_sha2) != SLH_PUBLIC_KEY_SIZE
            or len(self.slh_shake) != SLH_PUBLIC_KEY_SIZE
        ):
            raise Refused("key_set_invalid", "key sizes must be 32, 48 and 48 bytes", status=400)

    @classmethod
    def from_proto(cls, message: common_pb2.KeySet) -> KeySet:
        """The key set a protobuf KeySet carries."""
        return cls(message.ed25519, message.slh_dsa_sha2_192s, message.slh_dsa_shake_192s)

    @property
    def fields(self) -> tuple[bytes, bytes, bytes]:
        """The three label fields a key set enters a hash as."""
        return self.ed25519, self.slh_sha2, self.slh_shake


def owner_anchor(owner: KeySet) -> bytes:
    """OA = H2t(Label("owner", owner key set), 64)."""
    return h2t(label("owner", *owner.fields), 64)


def tenant_id(anchor: bytes) -> bytes:
    """tenant id = OA[0:8] ‖ OA[32:40]."""
    return anchor[0:8] + anchor[32:40]


def device_id(keys: KeySet) -> bytes:
    """device id = H2t(Label("device", device key set), 16)."""
    return h2t(label("device", *keys.fields), 16)


@dataclass(frozen=True)
class Statement:
    """A Statement message as received (§9.1)."""

    data: bytes
    tenant: bytes
    statement_class: str
    name: str
    version: int
    body: bytes
    signature: bytes

    @property
    def body_hash(self) -> bytes:
        """H2(body)."""
        return h2(self.body)

    def signature_input(self) -> bytes:
        """Label("statement", tenant, class, name, u64(version), H2(body))."""
        return label(
            "statement",
            self.tenant,
            self.statement_class.encode("ascii"),
            self.name.encode("ascii"),
            u64(self.version),
            self.body_hash,
        )


def parse_statement(data: bytes) -> Statement:
    """
    Parse a Statement envelope.

    Raises:
        Refused: 400 when it is not a canonical Statement or its class or name are
            not of [a-z0-9-]
    """
    message = parse_canonical(
        statement_pb2.Statement(), data, "statement_malformed", "statement", status=400
    )
    if not _NAME_RE.fullmatch(message.statement_class) or not _NAME_RE.fullmatch(message.name):
        raise Refused("statement_malformed", "class and name are [a-z0-9-]{1,64}", status=400)
    return Statement(
        data=data,
        tenant=message.tenant,
        statement_class=message.statement_class,
        name=message.name,
        version=message.version,
        body=message.body,
        signature=message.signature,
    )


def verify_owner_signature(statement: Statement, owner: KeySet) -> None:
    """
    Check the Ed25519 part of the owner's triple signature; the hash-based parts
    are not checked by the vault (§9.1).

    Raises:
        Refused: 422 signature_invalid
    """
    if len(statement.signature) != TRIPLE_SIGNATURE_SIZE or not ed25519.verify(
        owner.ed25519, statement.signature[: ed25519.SIGNATURE_SIZE], statement.signature_input()
    ):
        raise Refused("signature_invalid", "the owner's Ed25519 signature does not verify")


def _parse_body[M: Message](message: M, body: bytes, what: str) -> M:
    """Parse a statement body into `message`, refusing (422) what is not canonical."""
    return parse_canonical(message, body, "body_invalid", f"{what} body")


def _parse_directory(body: bytes) -> statement_pb2.Directory:
    """Parse a Directory body, refusing (422) what is not canonical."""
    return _parse_body(statement_pb2.Directory(), body, "directory")


@dataclass(frozen=True)
class DirectoryDevice:
    """
    What the vault needs of one directory device.

    Attributes:
        ed25519: The device's Ed25519 public key
        active: Whether it is active
        last_valid_seal: For a revoked device, (gen, epoch, seq, rh) of the last seal
            that counts, or None when none does
    """

    ed25519: bytes
    active: bool
    last_valid_seal: tuple[int, int, int, bytes] | None = None


@dataclass(frozen=True)
class DirectoryView:
    """What the vault needs of one directory version."""

    generations: frozenset[int]
    devices: dict[bytes, DirectoryDevice]


def directory_view(body: bytes) -> DirectoryView:
    """
    What the vault needs of a stored directory body (already checked when stored).

    Raises:
        Refused: 422 body_invalid when it does not parse
    """
    directory = _parse_directory(body)
    return DirectoryView(
        generations=frozenset(g.number for g in directory.generations),
        devices={
            d.id: DirectoryDevice(
                ed25519=d.keys.ed25519,
                active=d.status == statement_pb2.DEVICE_STATUS_ACTIVE,
                last_valid_seal=(
                    d.last_valid_seal.gen,
                    d.last_valid_seal.epoch,
                    d.last_valid_seal.seq,
                    d.last_valid_seal.record_hash,
                )
                if d.HasField("last_valid_seal")
                else None,
            )
            for d in directory.devices
        },
    )


def check_directory(body: bytes, owner: KeySet, previous_body: bytes | None) -> None:
    """
    Check a Directory body against the tenant and the previous version (§9.3).

    Args:
        body: The Directory message bytes
        owner: The tenant's owner key set
        previous_body: The previous version's body; None for version 1

    Raises:
        Refused: 422 body_invalid when it does not parse, names other owner keys,
            breaks the prev_hash chain, has not exactly one active generation or a
            generation of unknown status, lists a device twice, under an id its keys
            do not yield, with a role other than importer, or with a status
            its revocation does not agree with, or leaves out a device or generation
            the previous version lists
    """
    directory = _parse_directory(body)
    try:
        keys = [KeySet.from_proto(device.keys) for device in directory.devices]
        listed_owner = KeySet.from_proto(directory.owner)
    except Refused as exc:
        raise Refused("body_invalid", "a key set has keys of the wrong size") from exc
    if listed_owner != owner:
        raise Refused("body_invalid", "the directory names other owner keys")
    if directory.prev_hash != (b"" if previous_body is None else h2(previous_body)):
        raise Refused("body_invalid", "prev_hash does not name the previous version")
    numbers = [generation.number for generation in directory.generations]
    statuses = [generation.status for generation in directory.generations]
    if (
        0 in numbers
        or len(set(numbers)) != len(numbers)
        or statuses.count(statement_pb2.GENERATION_STATUS_ACTIVE) != 1
        or any(status not in _GENERATION_STATUSES for status in statuses)
    ):
        raise Refused(
            "body_invalid", "generations are unique, from 1, active or retired, exactly one active"
        )
    ids = [device.id for device in directory.devices]
    if len(set(ids)) != len(ids) or any(
        device_id(k) != device.id for k, device in zip(keys, directory.devices, strict=True)
    ):
        raise Refused("body_invalid", "a device is listed twice or under a foreign id")
    for device in directory.devices:
        if device.role not in _DEVICE_ROLES:
            raise Refused("body_invalid", "a device's role is importer")
        if not _revocation_agrees(device):
            raise Refused("body_invalid", "a device's status and revocation do not agree")
    if previous_body is not None:
        previous = _parse_directory(previous_body)
        if not {d.id for d in previous.devices} <= set(ids) or not {
            g.number for g in previous.generations
        } <= set(numbers):
            raise Refused("body_invalid", "directory entries are never removed")


_GENERATION_STATUSES = (
    statement_pb2.GENERATION_STATUS_ACTIVE,
    statement_pb2.GENERATION_STATUS_RETIRED,
)
_DEVICE_ROLES = (common_pb2.ROLE_IMPORTER,)


def _revocation_agrees(device: statement_pb2.Device) -> bool:
    """
    An active device names no revocation; a revoked one names its last valid seal,
    with a 128-byte record hash, or no_valid_seal set to true.
    """
    revoked_at = device.WhichOneof("revoked_at")
    if device.status == statement_pb2.DEVICE_STATUS_ACTIVE:
        return revoked_at is None
    if device.status != statement_pb2.DEVICE_STATUS_REVOKED:
        return False
    if revoked_at == "last_valid_seal":
        return len(device.last_valid_seal.record_hash) == H2_SIZE
    return revoked_at == "no_valid_seal" and device.no_valid_seal


@dataclass(frozen=True)
class RedactionTarget:
    """One position a redaction names."""

    device: bytes
    gen: int
    epoch: int
    seq: int
    body_hash: bytes


@dataclass(frozen=True)
class RedactionView:
    """What the vault applies of a redaction statement."""

    targets: tuple[RedactionTarget, ...]
    blob_ids: tuple[bytes, ...]


def check_redaction_name(name: str, version: int, stored_count: int) -> None:
    """
    Redaction names are "1", "2", … contiguous, each at version 1 (§9.2).

    Raises:
        Refused: 409 when it does not take the next free name at version 1
    """
    if not _REDACTION_NAME_RE.fullmatch(name) or int(name) != stored_count + 1 or version != 1:
        raise Refused(
            "redaction_not_next", f"the next redaction is {stored_count + 1}, version 1", 409
        )


def parse_redaction(body: bytes) -> RedactionView:
    """
    Parse a Redaction body.

    Raises:
        Refused: 422 body_invalid when it does not parse or an id or hash has the wrong size
    """
    redaction = _parse_body(statement_pb2.Redaction(), body, "redaction")
    targets = tuple(
        RedactionTarget(t.device, t.gen, t.epoch, t.seq, t.body_hash) for t in redaction.targets
    )
    if any(len(t.device) != DEVICE_ID_SIZE or len(t.body_hash) != H2_SIZE for t in targets):
        raise Refused("body_invalid", "a target's device id or body hash has the wrong size")
    if any(len(blob) != BLOB_ID_SIZE for blob in redaction.blob_ids):
        raise Refused("body_invalid", "a blob id is not 16 bytes")
    return RedactionView(targets=targets, blob_ids=tuple(redaction.blob_ids))


def check_purge(body: bytes, base_url: str, now_ms: int, skew_ms: int) -> bytes:
    """
    Check a Purge body against this vault and its clock (§9.2).

    Args:
        body: The Purge message bytes
        base_url: This vault's own base URL, compared exactly
        now_ms: The vault's clock
        skew_ms: How far the signer's wall time may run ahead of the vault's clock

    Returns:
        The purge's nonce, which the caller checks has not been seen

    Raises:
        Refused: 422 purge_invalid
    """
    purge = _parse_body(statement_pb2.Purge(), body, "purge")
    if purge.vault != base_url:
        raise Refused("purge_invalid", "the purge names another vault")
    if purge.not_after_ms <= now_ms:
        raise Refused("purge_invalid", "the purge has expired")
    if purge.not_after_ms - purge.wall_time_ms > PURGE_MAX_WINDOW_MS:
        raise Refused("purge_invalid", "not_after_ms is more than 7 days after the wall time")
    if purge.wall_time_ms > now_ms + skew_ms:
        raise Refused("purge_invalid", "the purge's wall time is ahead of this vault's clock")
    if len(purge.nonce) != NONCE_SIZE:
        raise Refused("purge_invalid", "the nonce is not 16 bytes")
    return purge.nonce


def check_claim(
    data: bytes,
    owner: KeySet,
    base_url: str,
    issuer: str,
    subject: str,
    now_ms: int,
) -> bytes:
    """
    Check the owner-signed claim presented with tenant creation (§9.2).

    Args:
        data: The Statement message bytes of class claim
        owner: The owner key set the tenant is created with
        base_url: This vault's own base URL, compared exactly
        issuer: The creating sign-in's OIDC issuer
        subject: The creating sign-in's OIDC subject
        now_ms: The vault's clock

    Returns:
        The claim's nonce, which the caller checks has not been seen

    Raises:
        Refused: 422 claim_invalid or signature_invalid
    """
    try:
        statement = parse_statement(data)
    except Refused as exc:
        raise Refused("claim_invalid", "the claim does not parse") from exc
    if (
        statement.tenant != tenant_id(owner_anchor(owner))
        or statement.statement_class != "claim"
        or statement.name != "main"
        or statement.version != 0
    ):
        raise Refused("claim_invalid", "the claim is not claim/main version 0 of this tenant")
    verify_owner_signature(statement, owner)
    claim = _parse_body(statement_pb2.Claim(), statement.body, "claim")
    if claim.vault != base_url:
        raise Refused("claim_invalid", "the claim names another vault")
    if claim.oidc_issuer != issuer or claim.oidc_subject != subject:
        raise Refused("claim_invalid", "the claim names another sign-in")
    if claim.not_after_ms <= now_ms:
        raise Refused("claim_invalid", "the claim has expired")
    if len(claim.nonce) != NONCE_SIZE:
        raise Refused("claim_invalid", "the nonce is not 16 bytes")
    return claim.nonce
