"""Blobs: write-once chunks, completion against hc, reads (format.md §7, API blobs)."""

from __future__ import annotations

import errno
import os
from pathlib import Path

import httpx
import pytest

from inkluse.v1 import statement_pb2
from tests.support.build import hh, now_ms
from tests.support.issuer import OPERATOR_SUBJECT
from tests.support.world import Tenant, Vault, b64, unb64

CHUNK = 2**20 + 32


@pytest.fixture()
def tenant(vault: Vault) -> Tenant:
    """A tenant with one device."""
    return vault.tenant(devices=1)


def put_chunk(
    tenant: Tenant, blob: str, index: int, data: bytes, who: str | None = None
) -> httpx.Response:
    """PUT one chunk, as the device's writer unless told otherwise."""
    return tenant.request(
        "PUT",
        f"/blobs/{blob}/chunks/{index}",
        who or tenant.writers[tenant.devices[0].id],
        content=data,
        headers={"content-type": "application/octet-stream"},
    )


def complete(tenant: Tenant, blob: str, count: int, hc: bytes) -> httpx.Response:
    """POST complete as the writer."""
    return tenant.request(
        "POST",
        f"/blobs/{blob}/complete",
        tenant.writers[tenant.devices[0].id],
        json={"chunk_count": count, "ciphertext_hash": b64(hc)},
    )


def upload(tenant: Tenant, chunks: list[bytes]) -> str:
    """Upload and complete a blob; its id."""
    blob = os.urandom(16).hex()
    for index, chunk in enumerate(chunks):
        assert put_chunk(tenant, blob, index, chunk).status_code == 200
    response = complete(tenant, blob, len(chunks), hh(b"".join(chunks)))
    assert response.status_code == 200, response.text
    return blob


def test_a_blob_uploads_completes_and_reads_back(tenant: Tenant) -> None:
    """Chunks in, the whole blob and a range out, listed with its hash."""
    chunks = [os.urandom(CHUNK), os.urandom(5000)]
    blob = upload(tenant, chunks)
    whole = b"".join(chunks)
    got = tenant.request("GET", f"/blobs/{blob}", tenant.reader)
    assert got.status_code == 200 and got.content == whole
    ranged = tenant.request(
        "GET", f"/blobs/{blob}", tenant.reader, headers={"range": "bytes=10-19"}
    )
    assert ranged.status_code == 206 and ranged.content == whole[10:20]
    beyond = tenant.request(
        "GET", f"/blobs/{blob}", tenant.reader, headers={"range": f"bytes={len(whole)}-"}
    )
    assert beyond.status_code == 416
    head = tenant.request("HEAD", f"/blobs/{blob}", tenant.reader)
    assert head.status_code == 200 and int(head.headers["content-length"]) == len(whole)
    listed = tenant.request("GET", "/blobs", tenant.reader).json()
    assert listed["blobs"] == [
        {
            "blob": blob,
            "device": tenant.devices[0].id.hex(),
            "size": len(whole),
            "ciphertext_hash": b64(hh(whole)),
            "chunk_count": 2,
        }
    ]
    again = tenant.request("GET", f"/blobs?after={listed['next_cursor']}", tenant.reader).json()
    assert again == {"blobs": [], "next_cursor": listed["next_cursor"]}


def test_a_stored_chunk_is_never_replaced(tenant: Tenant) -> None:
    """A second write to a stored chunk is 409 naming the stored hash; nothing changes."""
    blob, first = os.urandom(16).hex(), os.urandom(100)
    assert put_chunk(tenant, blob, 0, first).status_code == 200
    second = put_chunk(tenant, blob, 0, os.urandom(100))
    assert second.status_code == 409
    assert unb64(second.json()["chunk_hash"]) == hh(first)
    assert complete(tenant, blob, 1, hh(first)).status_code == 200
    assert tenant.request("GET", f"/blobs/{blob}", tenant.reader).content == first


def test_no_chunk_is_accepted_after_completion(tenant: Tenant) -> None:
    """A complete blob is 410 to further chunks."""
    blob = upload(tenant, [os.urandom(100)])
    assert put_chunk(tenant, blob, 1, os.urandom(100)).status_code == 410


def test_completion_checks_chunks_and_hash(tenant: Tenant) -> None:
    """A missing chunk, a short non-final chunk, or another hash is 422; nothing is listed."""
    blob = os.urandom(16).hex()
    assert put_chunk(tenant, blob, 0, os.urandom(1000)).status_code == 200
    assert put_chunk(tenant, blob, 2, os.urandom(1000)).status_code == 200
    for count, expected in ((3, "chunk_missing"), (1, "chunk_missing")):
        response = complete(tenant, blob, count, bytes(128))
        assert (response.status_code, response.json()["error"]) == (422, expected)
    assert put_chunk(tenant, blob, 1, os.urandom(1000)).status_code == 200
    response = complete(tenant, blob, 3, bytes(128))
    assert response.json()["error"] == "chunk_size"

    single = os.urandom(16).hex()
    assert put_chunk(tenant, single, 0, os.urandom(1000)).status_code == 200
    response = complete(tenant, single, 1, bytes(128))
    assert response.json()["error"] == "hash_mismatch"
    assert tenant.request("GET", "/blobs", tenant.reader).json()["blobs"] == []
    assert tenant.request("GET", f"/blobs/{single}", tenant.reader).status_code == 404


def test_an_oversized_chunk_is_refused(tenant: Tenant) -> None:
    """A chunk over 1 MiB + 32 bytes is 413."""
    assert put_chunk(tenant, os.urandom(16).hex(), 0, os.urandom(CHUNK + 1)).status_code == 413


def test_who_uploads(tenant: Tenant) -> None:
    """A reader uploads nothing; a device's writer starts a blob, which is then its device's."""
    blob = os.urandom(16).hex()
    assert put_chunk(tenant, blob, 0, os.urandom(100), tenant.reader).status_code == 403
    assert put_chunk(tenant, blob, 0, os.urandom(100)).status_code == 200
    assert put_chunk(tenant, blob, 1, os.urandom(100), tenant.admin).status_code == 200
    other = os.urandom(16).hex()
    mismatched = tenant.request(
        "PUT",
        f"/blobs/{blob}/chunks/2",
        tenant.admin,
        content=os.urandom(100),
        params={"device": other},
    )
    assert (mismatched.status_code, mismatched.json()["error"]) == (422, "device_mismatch")


def test_the_quota_counts_chunks(vault: Vault) -> None:
    """A chunk past the quota is 507."""
    tenant = vault.tenant(devices=1)
    used = tenant.request("GET", "", tenant.admin).json()["used_bytes"]
    response = vault.request(
        "PATCH",
        f"/api/v1/admin/tenants/{tenant.owner.anchor.hex()}",
        OPERATOR_SUBJECT,
        json={"quota_bytes": used + 1500},
    )
    assert response.status_code == 204
    blob = os.urandom(16).hex()
    assert put_chunk(tenant, blob, 0, os.urandom(1000)).status_code == 200
    response = put_chunk(tenant, blob, 1, os.urandom(1000))
    assert (response.status_code, response.json()["error"]) == (507, "quota_exceeded")


def test_a_full_blob_volume_is_answered_with_the_contract_body(
    vault: Vault, tenant: Tenant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A chunk the volume has no room for is 507 storage_full, a refusal the client reports
    as such, never a bare 500 it takes for an unreachable vault; nothing is charged or kept."""

    def no_room(fd: int) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    def files() -> set[Path]:
        return {path for path in vault.config.blobs.path.rglob("*") if path.is_file()}

    used, before = tenant.request("GET", "", tenant.admin).json()["used_bytes"], files()
    monkeypatch.setattr("inkluse_vault.blobs.os.fsync", no_room)
    blob = os.urandom(16).hex()
    response = put_chunk(tenant, blob, 0, os.urandom(1000))
    assert response.status_code == 507
    assert response.json()["error"] == "storage_full"
    monkeypatch.undo()
    assert tenant.request("GET", "", tenant.admin).json()["used_bytes"] == used
    assert files() == before


def test_a_redaction_deletes_the_blobs_it_names(tenant: Tenant) -> None:
    """Only an owner-signed redaction deletes a complete blob."""
    blob = upload(tenant, [os.urandom(100)])
    body = statement_pb2.Redaction(
        wall_time_ms=now_ms(), note_gen=1, blob_ids=[bytes.fromhex(blob)]
    )
    statement = tenant.owner.statement("redaction", "1", 1, body.SerializeToString())
    assert tenant.put_statement("redaction", "1", statement).status_code == 201
    assert tenant.request("GET", f"/blobs/{blob}", tenant.reader).status_code == 404
    assert tenant.request("GET", "/blobs", tenant.reader).json()["blobs"] == []
