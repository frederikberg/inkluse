"""Importing a folder vault archive (spec/api/folder-vault.md) into an empty tenant."""

from __future__ import annotations

import io
import json
import os
import tarfile

import httpx
import pytest

from inkluse.v1 import api_pb2, statement_pb2
from tests.support.build import Device, Owner, Writer, directory_body, hh, now_ms, rh_of
from tests.support.world import Tenant, Vault, b64, subject


def frame(kind: int, data: bytes) -> bytes:
    """One segment frame."""
    return bytes([kind]) + len(data).to_bytes(4, "big") + data


class Layout:
    """A folder vault layout of one owner, built in memory."""

    def __init__(self, owner: Owner) -> None:
        self.owner = owner
        self.files: dict[str, bytes] = {
            "inkluse-store.json": json.dumps(
                {"format": "inkluse-folder-1", "owner_anchor": owner.anchor.hex()}
            ).encode()
        }

    def statement(self, cls: str, name: str, version: int, body: bytes) -> None:
        """Add a signed statement."""
        self.files[f"statements/{cls}/{name}/{version:020d}.stmt"] = self.owner.statement(
            cls, name, version, body
        )

    def segment(self, device: Device, gen: int, epoch: int, frames: list[bytes]) -> None:
        """Add one epoch's segment."""
        self.files[f"streams/{device.id.hex()}/{gen:010d}/{epoch:010d}.seg"] = b"".join(frames)

    def tar(self) -> bytes:
        """The layout as an uncompressed tar stream."""
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as archive:
            for name, data in self.files.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
        return out.getvalue()


def post(tenant: Tenant, body: bytes, who: str | None = None) -> httpx.Response:
    """POST the archive as the admin."""
    return tenant.request(
        "POST",
        "/import",
        who or tenant.admin,
        content=body,
        headers={"content-type": "application/x-tar"},
    )


@pytest.fixture()
def empty(vault: Vault) -> Tenant:
    """A tenant that stores nothing."""
    tenant = vault.tenant(devices=0, directory=False)
    return tenant


def migrated(empty: Tenant, *, cut_at_a_seal: bool = True) -> tuple[Layout, dict[str, object]]:
    """A layout with a directory, a device's two epochs, a redaction with its tombstone,
    a revoked device cut at the record its revocation names (a seal, unless told
    otherwise a mark), and a blob."""
    owner = empty.owner
    keep, gone = Device(), Device()
    layout = Layout(owner)
    first = directory_body(owner, [keep, gone])
    layout.statement("directory", "main", 1, first)
    pin = (1, hh(first))

    writer = Writer(keep, owner.tenant, pin)
    epoch0 = writer.epoch_batch(b"first", b"redacted")
    epoch1 = writer.epoch_batch(b"later", seal=True)
    redacted = epoch0[2]
    layout.segment(
        keep,
        1,
        0,
        [
            frame(1, epoch0[0]),
            frame(1, epoch0[1]),
            frame(2, redacted[:84] + hh(redacted[84:])),
            frame(1, epoch0[3]),
        ],
    )
    layout.segment(keep, 1, 1, [frame(1, r) for r in epoch1])
    redaction = statement_pb2.Redaction(wall_time_ms=now_ms(), note_gen=1)
    redaction.targets.add(device=keep.id, gen=1, epoch=0, seq=2, body_hash=hh(redacted[84:]))
    layout.statement("redaction", "1", 1, redaction.SerializeToString())

    revoked_writer = Writer(gone, owner.tenant, pin)
    counted = revoked_writer.epoch_batch(b"before revocation", seal=cut_at_a_seal)
    after = revoked_writer.epoch_batch(b"after revocation")
    layout.segment(gone, 1, 0, [frame(1, r) for r in counted])
    layout.segment(gone, 1, 1, [frame(1, r) for r in after])
    second = statement_pb2.Directory()
    second.ParseFromString(directory_body(owner, [keep, gone], revoked=(gone,), prev=hh(first)))
    cut = second.devices[1]
    cut.last_valid_seal.gen, cut.last_valid_seal.epoch, cut.last_valid_seal.seq = 1, 0, 2
    cut.last_valid_seal.record_hash = rh_of(counted[-1])
    layout.statement("directory", "main", 2, second.SerializeToString())

    blob = os.urandom(3000)
    blob_id = os.urandom(16).hex()
    layout.files[f"blobs/{blob_id[:2]}/{blob_id}.blob"] = blob
    writer.pin = (2, hh(second.SerializeToString()))
    return layout, {
        "keep": keep,
        "gone": gone,
        "writer": writer,
        "epoch0": epoch0,
        "epoch1": epoch1,
        "counted": counted,
        "blob": (blob_id, blob),
    }


def test_an_archive_imports_as_a_reader_would_count_it(empty: Tenant) -> None:
    """Statements keep their versions, tombstones stay tombstones, a revoked device
    stops at its named seal, and blobs are listed by the hash of their bytes."""
    layout, parts = migrated(empty)
    response = post(empty, layout.tar())
    assert response.status_code == 201, response.text
    summary = response.json()
    assert summary["has_directory"] and summary["redactions"] == 1

    page = api_pb2.RecordPage()
    page.ParseFromString(empty.request("GET", "/records", empty.admin).content)
    served = {(r.WhichOneof("content"), r.record or r.tombstone.header) for r in page.records}
    epoch0 = parts["epoch0"]
    assert ("tombstone", epoch0[2][:84]) in served  # type: ignore[index]
    assert all(
        ("record", r) in served for r in [*parts["counted"], *parts["epoch1"], epoch0[0], epoch0[3]]
    )  # type: ignore[misc]
    assert len(page.records) == 4 + 3 + 3
    gone = parts["gone"].id.hex()
    assert empty.request("GET", f"/streams/{gone}/head", empty.admin).json()["epoch"] == 0
    blob_id, blob = parts["blob"]  # type: ignore[misc]
    listed = empty.request("GET", "/blobs", empty.admin).json()["blobs"]
    assert [(b["blob"], b["ciphertext_hash"]) for b in listed] == [(blob_id, b64(hh(blob)))]
    assert empty.request("GET", f"/blobs/{blob_id}", empty.admin).content == blob
    assert (
        empty.request("GET", "/statements/directory/main?version=1", empty.admin).content
        == layout.files["statements/directory/main/00000000000000000001.stmt"]
    )


def test_a_revocation_naming_a_mark_counts_nothing_of_the_stream(empty: Tenant) -> None:
    """A revocation names the device's last valid seal; where the stream holds a mark at
    that position with that rh, none of the revoked device's stream is imported."""
    layout, parts = migrated(empty, cut_at_a_seal=False)
    response = post(empty, layout.tar())
    assert response.status_code == 201, response.text
    gone = parts["gone"].id.hex()  # type: ignore[attr-defined]
    assert empty.request("GET", f"/streams/{gone}/head", empty.admin).json()["epoch"] is None
    page = api_pb2.RecordPage()
    page.ParseFromString(empty.request("GET", "/records", empty.admin).content)
    assert len(page.records) == 4 + 3


def test_an_imported_stream_continues(empty: Tenant) -> None:
    """The kept device appends its next epoch after the import, chained to the imported ones."""
    layout, parts = migrated(empty)
    assert post(empty, layout.tar()).status_code == 201
    keep, writer = parts["keep"], parts["writer"]
    who = subject("writer")
    empty.add_member(who, f"writer:{keep.id.hex()}")
    response = empty.request(
        "POST",
        f"/streams/{keep.id.hex()}/batches",
        who,
        content=api_pb2.RecordBatch(records=writer.epoch_batch(b"next")).SerializeToString(),
    )
    assert response.status_code == 200, response.text
    assert (response.json()["epoch"], response.json()["next_seq"]) == (2, 3)


@pytest.mark.parametrize("spoil", ["store", "unnamed tombstone", "signature", "redaction gap"])
def test_an_archive_that_does_not_verify_stores_nothing(empty: Tenant, spoil: str) -> None:
    """The first object that does not verify is named; the tenant stays empty."""
    layout, parts = migrated(empty)
    if spoil == "store":
        layout.files["inkluse-store.json"] = json.dumps(
            {"format": "inkluse-folder-1", "owner_anchor": Owner().anchor.hex()}
        ).encode()
    elif spoil == "unnamed tombstone":
        del layout.files["statements/redaction/1/00000000000000000001.stmt"]
    elif spoil == "signature":
        name = next(
            n for n in layout.files if n.endswith("0000000001.seg") and parts["keep"].id.hex() in n
        )
        data = bytearray(layout.files[name])
        # The epoch ends in a seal: flip a byte of its Ed25519 signature, which leads the
        # triple signature at its end.
        data[-32512] ^= 1
        layout.files[name] = bytes(data)
    else:
        body = layout.files.pop("statements/redaction/1/00000000000000000001.stmt")
        layout.files["statements/redaction/2/00000000000000000001.stmt"] = body
    response = post(empty, layout.tar())
    assert response.status_code == 422, response.text
    assert response.json()["error"] == "archive_invalid"
    summary = empty.request("GET", "", empty.admin).json()
    assert summary["streams"] == [] and summary["has_directory"] is False


def test_only_an_empty_tenant_accepts_an_import(vault: Vault) -> None:
    """A tenant that stores a directory refuses an import."""
    tenant = vault.tenant(devices=1)
    response = post(tenant, Layout(tenant.owner).tar())
    assert response.status_code == 409


def test_only_the_admin_imports(empty: Tenant) -> None:
    """A reader importing is 403."""
    assert post(empty, Layout(empty.owner).tar(), empty.reader).status_code == 403
