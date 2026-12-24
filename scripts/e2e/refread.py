"""
An archive read by the independent reference reader alone (tools/refdecrypt, written from
spec/format.md and sharing no code with the Rust core): a folder vault, as `inkluse mirror --to`
writes it, opened with a read key.

    python refread.py <folder vault> <read key file>

Verifies the directory chain and every redaction against the owner anchor, replays every device's
stream by the reader's rules (all three signatures of each seal, a revoked device only up to its
last valid seal, tombstones only where a redaction names them), opens every entry it may read and
every blob a media entry names, and checks each file against Signal's plaintext hash. Prints one
JSON document: the identities of the observations and the plaintext hashes of the media that
count, the shape of what was read, and what did not verify.
"""

import hashlib
import json
import struct
import sys
from collections.abc import Callable
from pathlib import Path

from inkluse_refdecrypt.crypto import FormatError
from inkluse_refdecrypt.reader import (
    Judge,
    Pin,
    Statement,
    apply_batch,
    chain_key,
    epoch_key,
    open_blob,
    open_entry,
    parse_record,
    parse_tombstone,
    tenant_id,
    text_decode,
    verify_directory_chain,
    verify_statement,
    writer_key,
)
from inkluse_refdecrypt.wire import Message, parse


def frames(segment: bytes) -> list[tuple[str, bytes]]:
    """The frames of one segment (spec/api/folder-vault.md); a cut-short last frame is ignored."""
    out, i = [], 0
    while i + 5 <= len(segment):
        kind, n = segment[i], struct.unpack(">I", segment[i + 1 : i + 5])[0]
        if i + 5 + n > len(segment):
            break
        if kind not in (1, 2):
            raise FormatError(f"segment frame type {kind}")
        out.append(("record" if kind == 1 else "tombstone", segment[i + 5 : i + 5 + n]))
        i += 5 + n
    return out


def batches(records: list[tuple[str, bytes]]) -> list[list[tuple[str, bytes]]]:
    """An epoch's records cut after every mark and seal, the way they were uploaded."""
    out: list[list[tuple[str, bytes]]] = [[]]
    for kind, b in records:
        out[-1].append((kind, b))
        if kind == "record" and parse_record(b).header.kind in ("mark", "seal"):
            out.append([])
    return [b for b in out if b]


def position(kind: str, b: bytes) -> tuple[int, int, int]:
    """A record's or tombstone's (gen, epoch, seq)."""
    header = parse_tombstone(b) if kind == "tombstone" else parse_record(b).header
    pos: tuple[int, int, int] = header.position
    return pos


def named_by(
    redacted: dict[tuple[bytes, tuple[int, int, int]], bytes], device: bytes
) -> Callable[[tuple[int, int, int], bytes], bool]:
    """Whether a redaction names `device`'s record at a position with that body hash."""
    return lambda pos, body_hash: redacted.get((device, pos)) == body_hash


def body_of(item: Message) -> str | None:
    """The text of a ChatItem's standard message, by the field numbers of Signal's backup.proto."""
    standard = item.message(11)
    text = standard.message(2) if standard else None
    return text.text(1) if text else None


Edit = tuple[str | None, tuple[str | None, ...]]


def signal_kinds(observation: Message) -> tuple[list[str], Edit | None]:
    """What a chat item observation carries that no other kind of check sees.

    Returns the plaintext hashes of its voice-message attachments (a MessageAttachment with
    flag 1) and, when it was edited, its newest text with the texts of its revisions.
    """
    if observation.uint(2) != 2:  # not a backup frame
        return [], None
    item = Message(observation.bytes_(4)).message(4)  # Frame.chatItem
    if item is None:
        return [], None
    standard = item.message(11)  # ChatItem.standardMessage
    voices = []
    for raw in standard.repeated(3) if standard else []:  # StandardMessage.attachments
        attachment = Message(raw)
        pointer = attachment.message(1)
        locator = pointer.message(13) if pointer else None  # FilePointer.locatorInfo
        if attachment.uint(2) == 1 and locator:  # Flag.VOICE_MESSAGE
            voices.append(locator.bytes_(10).hex())  # LocatorInfo.plaintextHash
    revisions = tuple(body_of(Message(r)) for r in item.repeated(6))  # ChatItem.revisions
    return voices, (body_of(item), revisions) if revisions else None


def main(vault: Path, read_key_file: Path) -> dict[str, object]:
    """Reads the folder vault `vault` with the read key in `read_key_file`."""
    store = json.loads((vault / "inkluse-store.json").read_text())
    oa = bytes.fromhex(store["owner_anchor"])
    tenant = tenant_id(oa)
    rk = parse("ReadKey", text_decode("inkluse-read-key-1", read_key_file.read_text().strip()))
    if rk.bytes_(1) != oa:
        raise FormatError("the read key names another archive")
    reader_keys = {Message(g).uint(1): Message(g).bytes_(2) for g in rk.repeated(3)}

    def statements(klass: str, name: str) -> list[Statement]:
        files = sorted((vault / "statements" / klass / name).glob("*.stmt"))
        return [Statement.parse(f.read_bytes()) for f in files]

    directories = verify_directory_chain(statements("directory", "main"), oa)
    newest = directories[-1]
    floor = rk.message(4)
    if floor is not None and Pin.parse(floor).version > newest.pin.version:
        raise FormatError("the vault serves an older device list than the read key was issued at")
    pins = {d.pin for d in directories}

    redacted: dict[tuple[bytes, tuple[int, int, int]], bytes] = {}
    redaction_dir = vault / "statements" / "redaction"
    names = (
        sorted((p.name for p in redaction_dir.iterdir()), key=int) if redaction_dir.exists() else []
    )
    for name in names:
        (st,) = statements("redaction", name)
        verify_statement(st, newest.owner, tenant)
        for t in parse("Redaction", st.body).repeated(1):
            m = Message(t)
            redacted[(m.bytes_(1), (m.uint(2), m.uint(3), m.uint(4)))] = m.bytes_(5)

    identities: set[str] = set()
    voice_notes: set[str] = set()
    edits: set[Edit] = set()
    # Signal's plaintext hash of each file → the BlobRef naming its blob.
    media: dict[str, Message] = {}
    devices: dict[str, dict[str, object]] = {}
    unreadable: list[str] = []
    streams = vault / "streams"
    for device_dir in sorted(streams.iterdir()) if streams.exists() else []:
        device = bytes.fromhex(device_dir.name)
        entry = newest.devices.get(device)
        if entry is None:
            raise FormatError(
                f"a stream of a device the directory does not list: {device_dir.name}"
            )
        counted = {"records": 0, "entries": 0, "left_out_after_revocation": 0}
        judge = Judge(
            tenant=tenant,
            device=device,
            keys=entry.keys,
            generation_listed=lambda g: g in newest.generations,
            pin_known=lambda p: p in pins,
            redacted=named_by(redacted, device),
            full_signatures=True,
            last_valid_seal=entry.last_valid_seal,
            revoked_without_seal=entry.revoked and entry.last_valid_seal is None,
        )
        cut = entry.last_valid_seal[0] if entry.last_valid_seal else None
        head = None
        segments = sorted(device_dir.glob("*/*.seg"))
        for seg in segments:
            for batch in batches(frames(seg.read_bytes())):
                if cut is not None and position(*batch[0]) > cut:
                    counted["left_out_after_revocation"] += len(batch)
                    continue
                head = apply_batch(head, batch, judge)
                for kind, b in batch:
                    pos = position(kind, b)
                    if cut is not None and pos > cut:
                        counted["left_out_after_revocation"] += 1
                        continue
                    counted["records"] += 1
                    if kind != "record" or parse_record(b).header.kind != "entry":
                        continue
                    if (device, pos) in redacted:
                        continue
                    g, e, _ = pos
                    if g not in reader_keys:
                        continue
                    ek = epoch_key(
                        chain_key(writer_key(reader_keys[g], device), e), tenant, device, g, e
                    )
                    try:
                        plain = parse("Entry", open_entry(ek, b))
                    except FormatError as err:
                        unreadable.append(f"{device_dir.name} {pos}: {err}")
                        continue
                    counted["entries"] += 1
                    if plain.has(1):
                        o = plain.message(1)
                        assert o is not None
                        identities.add(o.bytes_(6).hex())
                        voices, edit = signal_kinds(o)
                        voice_notes.update(voices)
                        if edit:
                            edits.add(edit)
                    elif plain.has(2):
                        file = plain.message(2)
                        blob_ref = file.message(1) if file else None
                        assert file is not None and blob_ref is not None
                        media[file.bytes_(8).hex()] = blob_ref
        devices[device_dir.name] = {
            **counted,
            "watched": entry.watched,
            "revoked": entry.revoked,
        }

    blob_bytes = 0
    for plaintext_hash, ref in media.items():
        blob_id = ref.bytes_(1)
        blob = (vault / "blobs" / blob_id.hex()[:2] / f"{blob_id.hex()}.blob").read_bytes()
        size = ref.uint(5)
        content = open_blob(
            ref.bytes_(2), blob_id, size, ref.uint(6), ref.bytes_(3), ref.bytes_(4), blob
        )
        if hashlib.sha256(content).hexdigest() != plaintext_hash:
            raise FormatError(f"blob {blob_id.hex()} is not the file Signal named")
        blob_bytes += size

    return {
        "identities": sorted(identities),
        "media": sorted(media),
        "media_bytes": blob_bytes,
        "voice_notes": sorted(voice_notes),
        "edits": [[latest, list(revisions)] for latest, revisions in sorted(edits, key=str)],
        "devices": devices,
        "directory_version": newest.pin.version,
        "generations": sorted(newest.generations),
        "redacted_positions": len(redacted),
        "unreadable": unreadable,
    }


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    try:
        print(json.dumps(main(Path(sys.argv[1]), Path(sys.argv[2]))))
    except FormatError as e:
        print(json.dumps({"error": str(e)}))
        sys.exit(1)
