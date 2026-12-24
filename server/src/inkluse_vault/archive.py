"""
Reading a folder vault archive (spec/api/folder-vault.md) for an import.

read_archive() verifies a tar of that layout as a reader without keys would and
returns what to store; it writes nothing. Statements are checked like a PUT
(owner Ed25519 signature, versions from 1 by 1, the directory chain, redaction
names 1, 2, …); streams like batches, one epoch at a time, under the archive's
newest directory; a revoked device counts only up to the seal its revocation
names (with "none", or when the stream does not reach a seal with that rh at that
position, nothing of it counts), and what does not count is left out; a tombstone only where a
redaction names its position and body hash; a blob by the hash of its bytes.
"""

from __future__ import annotations

import json
import re
import tarfile
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path

from inkluse_vault.format import Refused
from inkluse_vault.format.primitives import H2Stream
from inkluse_vault.format.records import (
    FRAME_TOMBSTONE,
    Kind,
    Record,
    parse_record,
    parse_segment,
    parse_tombstone,
)
from inkluse_vault.format.statements import (
    CLASSES,
    DirectoryView,
    KeySet,
    Statement,
    check_directory,
    directory_view,
    parse_redaction,
    parse_statement,
    verify_owner_signature,
)
from inkluse_vault.format.stream import BatchContext, StreamHead, accept_batch, check_shape

STORE_FORMAT = "inkluse-folder-1"
CHUNK_SIZE = 2**20 + 32
_READ_SIZE = 1 << 20

_STATEMENT = re.compile(r"^statements/([a-z0-9-]{1,64})/([a-z0-9-]{1,64})/([0-9]{20})\.stmt$")
_SEGMENT = re.compile(r"^streams/([0-9a-f]{32})/([0-9]{10})/([0-9]{10})\.seg$")
_BLOB = re.compile(r"^blobs/([0-9a-f]{2})/([0-9a-f]{32})\.blob$")


@dataclass
class ImportedStream:
    """One device's stream as it is to be stored."""

    records: list[Record] = field(default_factory=list)
    head: StreamHead | None = None


@dataclass(frozen=True)
class ImportedBlob:
    """One complete blob and where its bytes sit in the archive file."""

    blob_id: bytes
    offset: int
    size: int
    ciphertext_hash: bytes
    chunk_count: int


@dataclass
class Archive:
    """Everything an archive holds that counts, verified."""

    statements: list[Statement] = field(default_factory=list)
    streams: dict[bytes, ImportedStream] = field(default_factory=dict)
    blobs: list[ImportedBlob] = field(default_factory=list)

    @property
    def size(self) -> int:
        """The bytes the import adds to the tenant's usage."""
        return (
            sum(len(s.data) for s in self.statements)
            + sum(len(r.data) for s in self.streams.values() for r in s.records)
            + sum(b.size for b in self.blobs)
        )


def _refuse(name: str, exc: Refused) -> Refused:
    """A refusal naming the archive object it is about."""
    return Refused("archive_invalid", f"{name}: {exc.detail or exc.code}")


def read_archive(path: Path, anchor: bytes, tenant_id: bytes, owner: KeySet) -> Archive:
    """
    Verify a tar archive of the folder vault layout for one tenant.

    Raises:
        Refused: 422 archive_invalid naming the first object that does not verify
    """
    try:
        tar = tarfile.open(path, mode="r:")
    except tarfile.TarError as exc:
        raise Refused("archive_invalid", "the body is not an uncompressed tar archive") from exc
    with tar:
        return _read(tar, anchor, tenant_id, owner)


def _read(tar: tarfile.TarFile, anchor: bytes, tenant_id: bytes, owner: KeySet) -> Archive:
    """read_archive() on an open archive."""
    members: dict[str, tarfile.TarInfo] = {}
    for member in tar:
        name = member.name.removeprefix("./")
        if member.isreg() and not name.startswith("incoming/"):
            members[name] = member

    def read(name: str) -> bytes:
        extracted = tar.extractfile(members[name])
        assert extracted is not None
        return extracted.read()

    if "inkluse-store.json" not in members:
        raise Refused("archive_invalid", "inkluse-store.json is missing")
    try:
        store = json.loads(read("inkluse-store.json"))
    except ValueError as exc:
        raise Refused("archive_invalid", "inkluse-store.json is not JSON") from exc
    if store != {"format": STORE_FORMAT, "owner_anchor": anchor.hex()}:
        raise Refused("archive_invalid", "inkluse-store.json names another format or tenant")

    archive = Archive()
    view, pins, redacted = _statements(members, read, archive, tenant_id, owner)
    _streams(members, read, archive, tenant_id, view, pins, redacted)
    _blobs(tar, members, archive)
    return archive


def _statements(
    members: dict[str, tarfile.TarInfo],
    read: Callable[[str], bytes],
    archive: Archive,
    tenant_id: bytes,
    owner: KeySet,
) -> tuple[DirectoryView | None, dict[int, bytes], dict[tuple[bytes, int, int, int], bytes]]:
    """Verify every statement; the newest directory, the pins, and the redacted positions."""
    versions: dict[tuple[str, str], list[int]] = defaultdict(list)
    for name in members:
        match = _STATEMENT.fullmatch(name)
        if match:
            versions[(match[1], match[2])].append(int(match[3]))
    redactions = [n for c, n in versions if c == "redaction"]
    if sorted(redactions) != sorted(str(i) for i in range(1, len(redactions) + 1)):
        raise Refused("archive_invalid", "redaction names are not 1, 2, … contiguous")
    order = sorted(k for k in versions if k[0] != "redaction") + [
        ("redaction", str(i)) for i in range(1, len(redactions) + 1)
    ]
    pins: dict[int, bytes] = {}
    redacted: dict[tuple[bytes, int, int, int], bytes] = {}
    latest_directory: bytes | None = None
    for cls, stmt_name in order:
        previous: bytes | None = None
        for index, version in enumerate(sorted(versions[(cls, stmt_name)])):
            name = f"statements/{cls}/{stmt_name}/{version:020d}.stmt"
            try:
                statement = parse_statement(read(name))
                if (
                    cls not in CLASSES
                    or statement.tenant != tenant_id
                    or (statement.statement_class, statement.name) != (cls, stmt_name)
                    or statement.version != version
                    or version != index + 1
                    or (cls != "redaction" and stmt_name != "main")
                    or (cls in ("purge", "redaction") and version != 1)
                ):
                    raise Refused("statement_mismatch", "path, envelope and version disagree")
                verify_owner_signature(statement, owner)
                if cls == "directory":
                    check_directory(statement.body, owner, previous)
                    previous = statement.body
                    pins[version] = statement.body_hash
                    latest_directory = statement.body
                elif cls == "redaction":
                    for target in parse_redaction(statement.body).targets:
                        position = (target.device, target.gen, target.epoch, target.seq)
                        redacted[position] = target.body_hash
            except Refused as exc:
                raise _refuse(name, exc) from exc
            archive.statements.append(statement)
    view = directory_view(latest_directory) if latest_directory is not None else None
    return view, pins, redacted


def _streams(
    members: dict[str, tarfile.TarInfo],
    read: Callable[[str], bytes],
    archive: Archive,
    tenant_id: bytes,
    view: DirectoryView | None,
    pins: dict[int, bytes],
    redacted: dict[tuple[bytes, int, int, int], bytes],
) -> None:
    """Verify every stream epoch by epoch, keeping what counts."""
    segments: dict[bytes, list[tuple[int, int, str]]] = defaultdict(list)
    for name in members:
        match = _SEGMENT.fullmatch(name)
        if match:
            segments[bytes.fromhex(match[1])].append((int(match[2]), int(match[3]), name))
    for device, epochs in sorted(segments.items()):
        entry = view.devices.get(device) if view else None
        if view is None or entry is None:
            raise Refused("archive_invalid", f"streams/{device.hex()}: not in the directory")
        if not entry.active and entry.last_valid_seal is None:
            continue
        # Signatures are judged under the device's keys whatever its status; the
        # revocation cut below decides what of a revoked device counts.
        judged = replace(view, devices={**view.devices, device: replace(entry, active=True)})
        # Each segment is judged whole, from its open, so no bytes of it are held before.
        ctx = BatchContext(
            tenant=tenant_id, device=device, directory=judged, pins=pins, epoch_bytes=0
        )
        stream = ImportedStream()
        reached_cut = False
        for gen, epoch, name in sorted(epochs):
            try:
                records = _segment_records(read(name), device, gen, epoch, redacted)
                cut = entry.last_valid_seal
                if cut is not None and (cut[0], cut[1]) == (gen, epoch):
                    records = records[: cut[2] + 1]
                    if (
                        len(records) != cut[2] + 1
                        or records[-1].header.kind != Kind.SEAL
                        or records[-1].rh != cut[3]
                    ):
                        break
                    reached_cut = True
                check_shape(records, tenant_id, device)
                stream.head = accept_batch(stream.head, records, ctx)
            except Refused as exc:
                raise _refuse(name, exc) from exc
            stream.records += records
            if reached_cut:
                break
        if entry.active or reached_cut:
            archive.streams[device] = stream


def _segment_records(
    data: bytes,
    device: bytes,
    gen: int,
    epoch: int,
    redacted: dict[tuple[bytes, int, int, int], bytes],
) -> list[Record]:
    """The records of one segment, each at the position its path and frame index name."""
    records: list[Record] = []
    for seq, (frame_type, frame) in enumerate(parse_segment(data)):
        record = parse_tombstone(frame) if frame_type == FRAME_TOMBSTONE else parse_record(frame)
        if record.header.position != (gen, epoch, seq):
            raise Refused("record_misaddressed", f"the frame at seq {seq} names another position")
        if (
            frame_type == FRAME_TOMBSTONE
            and redacted.get((device, gen, epoch, seq)) != record.body_hash
        ):
            raise Refused("tombstone_unnamed", f"no redaction names the tombstone at seq {seq}")
        records.append(record)
    if not records:
        raise Refused("batch_empty", "the segment holds no record")
    return records


def _blobs(tar: tarfile.TarFile, members: dict[str, tarfile.TarInfo], archive: Archive) -> None:
    """Hash every complete blob where it sits in the archive."""
    for name, member in sorted(members.items()):
        match = _BLOB.fullmatch(name)
        if not match:
            continue
        if not match[2].startswith(match[1]):
            raise Refused("archive_invalid", f"{name}: filed under another prefix")
        count = -(-member.size // CHUNK_SIZE)
        if count < 1 or member.size <= 32 * count:
            raise Refused("archive_invalid", f"{name}: not a sealed blob")
        extracted = tar.extractfile(member)
        assert extracted is not None
        digest = H2Stream()
        while piece := extracted.read(_READ_SIZE):
            digest.update(piece)
        archive.blobs.append(
            ImportedBlob(
                blob_id=bytes.fromhex(match[2]),
                offset=member.offset_data,
                size=member.size,
                ciphertext_hash=digest.digest(),
                chunk_count=count,
            )
        )
