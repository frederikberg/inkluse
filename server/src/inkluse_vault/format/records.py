"""Records of spec/format.md §4 and §6: header, layouts, record hash, tombstone, chains."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum

from inkluse.v1 import record_pb2
from inkluse_vault.format import Refused
from inkluse_vault.format.ed25519 import SIGNATURE_SIZE
from inkluse_vault.format.messages import parse_canonical
from inkluse_vault.format.primitives import H2_SIZE, h2, label, padded_len

MAGIC = b"IKL1"
HEADER_SIZE = 84
TOMBSTONE_SIZE = HEADER_SIZE + H2_SIZE
MAX_SEQ = 4095
TRIPLE_SIGNATURE_SIZE = 64 + 16224 + 16224
MAX_CLEAR_MESSAGE = 64 * 1024
MAX_PADDED_PLAINTEXT = 2**24
# Two AEAD tags beyond the padded plaintext.
ENTRY_OVERHEAD = 32
MAX_ENTRY_SIZE = HEADER_SIZE + MAX_PADDED_PLAINTEXT + ENTRY_OVERHEAD
MAX_CLEAR_SIZE = HEADER_SIZE + 4 + MAX_CLEAR_MESSAGE + TRIPLE_SIGNATURE_SIZE
MAX_RECORD_SIZE = max(MAX_ENTRY_SIZE, MAX_CLEAR_SIZE)
# Record bytes an epoch holds at most, a tombstone counting as its 212 (§4.4).
MAX_EPOCH_BYTES = 2**26


class Kind(IntEnum):
    """Record kinds (§4.1)."""

    OPEN = 0
    ENTRY = 1
    MARK = 2
    SEAL = 3


CHECKPOINT_KINDS = (Kind.MARK, Kind.SEAL)


@dataclass(frozen=True)
class Header:
    """The 84-byte header of a record."""

    raw: bytes
    kind: Kind
    tenant: bytes
    device: bytes
    gen: int
    epoch: int
    seq: int

    @property
    def position(self) -> tuple[int, int, int]:
        """(gen, epoch, seq)."""
        return self.gen, self.epoch, self.seq


@dataclass(frozen=True)
class Record:
    """
    A record as received, split into its parts.

    Attributes:
        data: The whole record, exactly as received
        header: Its parsed header
        body_hash: H2(record[84:])
        rh: The record hash (§4.3)
        message: The clear message bytes (open, mark, seal); empty for an entry
        signatures: The signature bytes (open, mark, seal); empty for an entry
        tombstone: Whether `data` is a tombstone standing in for the entry
    """

    data: bytes
    header: Header
    body_hash: bytes
    rh: bytes
    message: bytes
    signatures: bytes
    tombstone: bool = False


def parse_header(data: bytes) -> Header:
    """
    Parse and check a record header.

    Raises:
        Refused: An unknown magic, kind, suite or flags value, a generation of 0,
            a seq above 4095, an open at a seq other than 0 or another kind at seq 0,
            or a salt on a clear record
    """
    if len(data) < HEADER_SIZE:
        raise Refused("record_malformed", "shorter than a header")
    raw = data[:HEADER_SIZE]
    if raw[0:4] != MAGIC:
        raise Refused("record_malformed", "unknown magic")
    if raw[4] not in Kind._value2member_map_:
        raise Refused("record_malformed", f"unknown kind {raw[4]}")
    if raw[5] != 0:
        raise Refused("record_malformed", f"unknown suite {raw[5]}")
    if raw[6:8] != b"\0\0":
        raise Refused("record_malformed", "unknown flags")
    header = Header(
        raw=raw,
        kind=Kind(raw[4]),
        tenant=raw[8:24],
        device=raw[24:40],
        gen=int.from_bytes(raw[40:44], "big"),
        epoch=int.from_bytes(raw[44:48], "big"),
        seq=int.from_bytes(raw[48:52], "big"),
    )
    if header.gen < 1:
        raise Refused("record_malformed", "generation 0")
    if header.seq > MAX_SEQ:
        raise Refused("record_malformed", f"seq {header.seq} above {MAX_SEQ}")
    if (header.kind == Kind.OPEN) != (header.seq == 0):
        raise Refused("record_malformed", "an epoch's open is its record at seq 0, and only it")
    if header.kind != Kind.ENTRY and raw[52:84] != bytes(32):
        raise Refused("record_malformed", "a clear record carries a salt")
    return header


def check_size(data: bytes) -> None:
    """
    Refuse a record larger than its kind allows, before anything is hashed.

    Raises:
        Refused: 413 record_too_large
    """
    limit = MAX_ENTRY_SIZE if len(data) > 4 and data[4] == Kind.ENTRY else MAX_CLEAR_SIZE
    if len(data) > limit:
        raise Refused("record_too_large", f"{len(data)} bytes", status=413)


def record_hash(header: bytes, body_hash: bytes) -> bytes:
    """rh = H2(Label("record", header, H2(body)))."""
    return h2(label("record", header, body_hash))


def parse_record(data: bytes) -> Record:
    """
    Parse a record and compute its record hash.

    Raises:
        Refused: A malformed header or layout (§4.1, §4.2)
    """
    header = parse_header(data)
    message = signatures = b""
    if header.kind == Kind.ENTRY:
        padded = len(data) - HEADER_SIZE - ENTRY_OVERHEAD
        if padded < 0 or padded_len(padded) != padded:
            raise Refused("record_malformed", "an entry's plaintext length is not a padded length")
    else:
        if len(data) < HEADER_SIZE + 4:
            raise Refused("record_malformed", "clear record without a message length")
        length = int.from_bytes(data[HEADER_SIZE : HEADER_SIZE + 4], "big")
        if length > MAX_CLEAR_MESSAGE:
            raise Refused("record_too_large", "clear message above 64 KiB", status=413)
        start = HEADER_SIZE + 4
        message = data[start : start + length]
        signatures = data[start + length :]
        expected = TRIPLE_SIGNATURE_SIZE if header.kind == Kind.SEAL else SIGNATURE_SIZE
        if len(message) != length or len(signatures) != expected:
            raise Refused("record_malformed", "clear record length does not match its kind")
    body_hash = h2(data[HEADER_SIZE:])
    return Record(
        data=data,
        header=header,
        body_hash=body_hash,
        rh=record_hash(header.raw, body_hash),
        message=message,
        signatures=signatures,
    )


def tombstone(record: Record) -> bytes:
    """header ‖ H2(body), the 212 bytes that stand in for a redacted entry."""
    return record.header.raw + record.body_hash


def record_signature_input(header: bytes, message: bytes) -> bytes:
    """m = Label("record-sig", header, msg) (§6.1)."""
    return label("record-sig", header, message)


def chain_step(t: bytes, rh: bytes) -> bytes:
    """t_i = H2(Label("chain", t_{i-1}, rh(record_i)))."""
    return h2(label("chain", t, rh))


def genesis(tenant: bytes, device: bytes) -> bytes:
    """u_{-1} = H2(Label("genesis", tenant, device))."""
    return h2(label("genesis", tenant, device))


def epoch_chain_step(u: bytes, final_rh: bytes) -> bytes:
    """u_k = H2(Label("epoch-chain", u_{k-1}, rh(final checkpoint)))."""
    return h2(label("epoch-chain", u, final_rh))


def parse_open(message: bytes) -> record_pb2.Open:
    """
    The Open message of an open record.

    Raises:
        Refused: It is not a canonical Open, u_prev is not 128 bytes, or it carries
            no directory pin hash of 128 bytes
    """
    parsed = parse_canonical(record_pb2.Open(), message, "record_malformed", "open message")
    if len(parsed.u_prev) != H2_SIZE:
        raise Refused("record_malformed", "open u_prev is not 128 bytes")
    if len(parsed.directory.body_hash) != H2_SIZE:
        raise Refused("record_malformed", "open directory pin hash is not 128 bytes")
    return parsed


def parse_checkpoint(message: bytes) -> record_pb2.Checkpoint:
    """
    The Checkpoint message of a mark or seal.

    Raises:
        Refused: It is not a canonical Checkpoint, or a hash field is not 128 bytes
    """
    parsed = parse_canonical(
        record_pb2.Checkpoint(), message, "record_malformed", "checkpoint message"
    )
    if len(parsed.t_prev) != H2_SIZE or len(parsed.u_prev) != H2_SIZE:
        raise Refused("record_malformed", "checkpoint t_prev or u_prev is not 128 bytes")
    if len(parsed.directory.body_hash) != H2_SIZE:
        raise Refused("record_malformed", "checkpoint directory pin hash is not 128 bytes")
    return parsed


FRAME_RECORD = 1
FRAME_TOMBSTONE = 2


def parse_segment(data: bytes) -> list[tuple[int, bytes]]:
    """
    The frames of a folder vault segment (spec/api/folder-vault.md): each
    u8(type) ‖ u32(len) ‖ data. A frame cut short at the end is an append in progress
    and is left out.

    Raises:
        Refused: An unknown frame type
    """
    frames: list[tuple[int, bytes]] = []
    offset = 0
    while len(data) - offset >= 5:
        frame_type = data[offset]
        end = offset + 5 + int.from_bytes(data[offset + 1 : offset + 5], "big")
        if end > len(data):
            break
        if frame_type not in (FRAME_RECORD, FRAME_TOMBSTONE):
            raise Refused("record_malformed", f"unknown frame type {frame_type}")
        frames.append((frame_type, data[offset + 5 : end]))
        offset = end
    return frames


def parse_tombstone(data: bytes) -> Record:
    """
    A tombstone, header ‖ H2(body), as the record it stands in for; its rh equals that
    record's.

    Raises:
        Refused: Not 212 bytes, a malformed header, or a kind other than entry
    """
    if len(data) != TOMBSTONE_SIZE:
        raise Refused("record_malformed", "a tombstone is 212 bytes")
    header = parse_header(data)
    if header.kind != Kind.ENTRY:
        raise Refused("record_malformed", "only entries can be tombstones")
    body_hash = data[HEADER_SIZE:]
    return Record(
        data=data,
        header=header,
        body_hash=body_hash,
        rh=record_hash(header.raw, body_hash),
        message=b"",
        signatures=b"",
        tombstone=True,
    )
