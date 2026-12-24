"""
Appending batches: what the vault stores, and each refusal format.md §4 and §10.2
give it. Every refusal leaves the stored head as it was.
"""

from __future__ import annotations

import os

import pytest

from inkluse.v1 import api_pb2, statement_pb2
from tests.support.build import MARK, Writer, header, hh, now_ms, rh_of
from tests.support.world import Tenant, Vault, unb64


@pytest.fixture()
def tenant(vault: Vault) -> Tenant:
    """A tenant with two devices and a directory."""
    return vault.tenant(devices=2)


def head(tenant: Tenant, index: int = 0) -> dict[str, object]:
    """The stored head of a device's stream."""
    response = tenant.request(
        "GET", f"/streams/{tenant.devices[index].id.hex()}/head", tenant.reader
    )
    assert response.status_code == 200, response.text
    body: dict[str, object] = response.json()
    return body


def records(tenant: Tenant, who: str | None = None) -> api_pb2.RecordPage:
    """Every stored record of the tenant, as a reader sees them."""
    response = tenant.request("GET", "/records", who or tenant.reader)
    assert response.status_code == 200, response.text
    page = api_pb2.RecordPage()
    page.ParseFromString(response.content)
    return page


def refused(tenant: Tenant, batch: list[bytes], status: int, code: str) -> None:
    """Append a batch and assert it is refused with this status and code, storing nothing."""
    before = head(tenant)
    response = tenant.append(batch)
    assert response.status_code == status, response.text
    if status != 409:
        assert response.json()["error"] == code
    assert head(tenant) == before


def test_epochs_chain_and_are_served_in_ingest_order(tenant: Tenant) -> None:
    """Three epochs across two devices store and come back in the order they arrived,
    each record exactly as uploaded."""
    first, second = tenant.writer(0), tenant.writer(1)
    sent: list[bytes] = []
    for writer, index in ((first, 0), (second, 1), (first, 0)):
        batch = writer.epoch_batch(b"one", b"two")
        response = tenant.append(batch, index)
        assert response.status_code == 200, response.text
        sent += batch

    assert [r.record for r in records(tenant).records] == sent
    stored = head(tenant)
    assert stored["epoch"] == 1 and stored["next_seq"] == 4 and stored["final"] is True
    assert unb64(str(stored["t"])) == first.t


def test_the_summary_serves_the_open_record_of_the_newest_epoch(tenant: Tenant) -> None:
    """Each epoch opens the stream again; the summary names the open record of the newest."""
    writer = tenant.writer()
    opened = []
    for _ in range(3):
        batch = writer.epoch_batch(b"one")
        assert tenant.append(batch).status_code == 200
        opened.append(batch[0])
        stream = tenant.request("GET", "", tenant.reader).json()["streams"][0]
        assert unb64(stream["newest_open"]) == opened[-1]


def test_an_epoch_continues_over_several_batches(tenant: Tenant) -> None:
    """A non-final mark leaves the epoch open for the next batch to continue."""
    writer = tenant.writer()
    assert (
        tenant.append(
            [writer.open(), writer.entry(b"a"), writer.checkpoint(final=False)]
        ).status_code
        == 200
    )
    assert (
        tenant.append([writer.entry(b"b"), writer.checkpoint(final=True, seal=True)]).status_code
        == 200
    )
    assert head(tenant)["next_seq"] == 5


def test_an_exact_repeat_is_answered_as_stored(tenant: Tenant) -> None:
    """Re-sending stored bytes changes nothing and answers 200 with the head."""
    writer = tenant.writer()
    batch = writer.epoch_batch(b"x")
    assert tenant.append(batch).status_code == 200
    again = tenant.append(batch)
    assert again.status_code == 200
    assert len(records(tenant).records) == len(batch)


def test_other_bytes_at_a_stored_position_are_refused_with_the_head(tenant: Tenant) -> None:
    """A second, differently signed batch at a stored position is a 409 naming the head."""
    writer = tenant.writer()
    assert tenant.append(writer.epoch_batch(b"x")).status_code == 200
    other = tenant.writer()
    response = tenant.append(other.epoch_batch(b"y"))
    assert response.status_code == 409
    assert response.json()["next_seq"] == 3


def test_a_gap_is_refused(tenant: Tenant) -> None:
    """A batch starting past the stored count does not continue the stream."""
    writer = tenant.writer()
    assert tenant.append([writer.open(), writer.checkpoint(final=False)]).status_code == 200
    writer.entry(b"lost")
    refused(
        tenant, [writer.entry(b"after"), writer.checkpoint(final=True)], 409, "not_continuation"
    )


def test_an_open_while_the_epoch_is_not_final_is_refused(tenant: Tenant) -> None:
    """A new epoch only follows a final checkpoint."""
    writer = tenant.writer()
    assert tenant.append([writer.open(), writer.checkpoint(final=False)]).status_code == 200
    refused(tenant, writer.epoch_batch(b"x"), 409, "not_continuation")


def test_a_batch_must_end_in_a_checkpoint(tenant: Tenant) -> None:
    """Records not under a checkpoint are never stored."""
    writer = tenant.writer()
    refused(tenant, [writer.open(), writer.entry(b"x")], 422, "no_checkpoint")


def test_a_wrong_t_prev_is_refused(tenant: Tenant) -> None:
    """A checkpoint whose t_prev differs from the chain the vault computes."""
    writer = tenant.writer()
    opening = writer.open()
    writer.entry(b"left out")
    refused(tenant, [opening, writer.checkpoint(final=True)], 422, "batch_malformed")
    writer = tenant.writer()
    opening, entry = writer.open(), writer.entry(b"x")
    writer.t = bytes(128)
    refused(tenant, [opening, entry, writer.checkpoint(final=True)], 422, "chain_mismatch")


def test_a_wrong_u_prev_at_the_epoch_boundary_is_refused(tenant: Tenant) -> None:
    """An open whose u_prev is not u after the device's previous epoch."""
    writer = tenant.writer()
    assert tenant.append(writer.epoch_batch()).status_code == 200
    writer.u = bytes(128)
    refused(tenant, writer.epoch_batch(), 422, "chain_mismatch")


def test_a_bad_signature_is_refused(tenant: Tenant) -> None:
    """A clear record signed by another device's key."""
    writer = tenant.writer(0)
    writer.device = tenant.devices[1]
    forged = Writer(tenant.devices[1], tenant.owner.tenant, writer.pin)
    batch = forged.epoch_batch(b"x")
    # The second device's records, readdressed to the first device's stream.
    first = tenant.devices[0].id
    readdressed = [r[:24] + first + r[40:] for r in batch]
    refused(tenant, readdressed, 422, "signature_invalid")


def test_a_header_naming_another_device_or_tenant_is_refused(tenant: Tenant) -> None:
    """Every header names the route's tenant and device."""
    writer = Writer(tenant.devices[1], tenant.owner.tenant, tenant.writer().pin)
    refused(tenant, writer.epoch_batch(), 422, "record_misaddressed")
    writer = Writer(tenant.devices[0], bytes(16), tenant.writer().pin)
    refused(tenant, writer.epoch_batch(), 422, "record_misaddressed")


@pytest.mark.parametrize(
    ("offset", "value"),
    [(0, b"IKL2"), (4, b"\x07"), (5, b"\x01"), (6, b"\x00\x01"), (48, (4096).to_bytes(4, "big"))],
    ids=["magic", "kind", "suite", "flags", "seq"],
)
def test_unknown_header_values_are_refused(tenant: Tenant, offset: int, value: bytes) -> None:
    """Unknown magic, kind, suite, flags, or a seq above 4095 refuse the batch."""
    batch = tenant.writer().epoch_batch(b"x")
    batch[1] = batch[1][:offset] + value + batch[1][offset + len(value) :]
    refused(tenant, batch, 422, "record_malformed")


def test_a_salt_on_a_clear_record_is_refused(tenant: Tenant) -> None:
    """Open, mark and seal carry 32 zero bytes of salt."""
    batch = tenant.writer().epoch_batch()
    batch[0] = batch[0][:52] + b"\x01" * 32 + batch[0][84:]
    refused(tenant, batch, 422, "record_malformed")


def test_trailing_bytes_are_refused(tenant: Tenant) -> None:
    """A clear record ends at its signatures."""
    batch = tenant.writer().epoch_batch()
    batch[-1] += b"\0"
    refused(tenant, batch, 422, "record_malformed")


def test_a_device_not_active_in_the_directory_is_refused(vault: Vault) -> None:
    """A revoked device writes nothing more."""
    tenant = vault.tenant(devices=1)
    writer = tenant.writer()
    assert tenant.append(writer.epoch_batch()).status_code == 200
    tenant.put_directory(revoked=(tenant.devices[0],))
    writer.pin = (tenant.directory_version, tenant.directory_hash)
    refused(tenant, writer.epoch_batch(), 422, "device_not_active")


def test_an_epoch_holds_at_most_64_mib_of_record_bytes(tenant: Tenant) -> None:
    """
    The limit counts what the vault holds of the epoch across batches, a redacted
    entry as its 212-byte tombstone.
    """
    largest = 2**24
    writer = tenant.writer()
    first = [
        writer.open(),
        *(writer.filler(largest) for _ in range(3)),
        writer.checkpoint(final=False),
    ]
    assert tenant.append(first).status_code == 200
    position = writer.seq, writer.t
    refused(tenant, [writer.filler(largest), writer.checkpoint(final=True)], 422, "epoch_too_large")

    body = statement_pb2.Redaction(wall_time_ms=now_ms(), note_gen=1, sealed_note=os.urandom(64))
    body.targets.add(
        device=tenant.devices[0].id, gen=1, epoch=0, seq=1, body_hash=hh(first[1][84:])
    )
    statement = tenant.owner.statement("redaction", "1", 1, body.SerializeToString())
    assert tenant.put_statement("redaction", "1", statement).status_code == 201
    writer.seq, writer.t = position
    response = tenant.append([writer.filler(largest), writer.checkpoint(final=True)])
    assert response.status_code == 200, response.text


def test_no_batch_is_stored_before_a_directory(vault: Vault) -> None:
    """Without a directory no device is active and no generation listed."""
    tenant = vault.tenant(devices=1, directory=False)
    writer = Writer(tenant.devices[0], tenant.owner.tenant, (1, bytes(128)))
    response = tenant.append(writer.epoch_batch())
    assert response.status_code == 422
    assert response.json()["error"] == "generation_rule"


def test_a_pin_the_vault_does_not_hold_is_refused(tenant: Tenant) -> None:
    """The closing checkpoint pins a directory version the vault holds, with its hash."""
    writer = tenant.writer()
    writer.pin = (tenant.directory_version, bytes(128))
    refused(tenant, writer.epoch_batch(), 422, "pin_unknown")
    writer = tenant.writer()
    writer.pin = (tenant.directory_version + 1, tenant.directory_hash)
    refused(tenant, writer.epoch_batch(), 422, "pin_unknown")


def test_the_generation_rule(vault: Vault) -> None:
    """A later listed generation starts at epoch 0; after it, the earlier one is closed."""
    tenant = vault.tenant(devices=1, directory=False)
    tenant.put_directory(generations=(1, 2))
    writer = tenant.writer()
    assert tenant.append(writer.epoch_batch()).status_code == 200

    unlisted = tenant.writer()
    unlisted.u = writer.u
    unlisted.gen, unlisted.epoch = 3, -1
    refused(tenant, unlisted.epoch_batch(), 422, "generation_rule")

    later = [writer.open(gen=2), writer.checkpoint(final=True, seal=True)]
    assert tenant.append(later).status_code == 200
    old = tenant.writer()
    old.u, old.epoch = writer.u, 0
    refused(tenant, old.epoch_batch(), 422, "generation_rule")


def test_a_reader_cannot_append_and_a_writer_only_to_its_own_device(tenant: Tenant) -> None:
    """Roles decide who appends where."""
    batch = tenant.writer(0).epoch_batch()
    assert tenant.append(batch, who=tenant.reader).status_code == 403
    assert tenant.append(batch, who=tenant.writers[tenant.devices[1].id]).status_code == 403
    assert tenant.append(batch, who=tenant.admin).status_code == 200


def test_an_oversized_batch_is_refused_before_reading(vault: Vault, tenant: Tenant) -> None:
    """A body over limits.max_batch_bytes is 413."""
    limit = vault.config.limits.max_batch_bytes
    response = tenant.request(
        "POST",
        f"/streams/{tenant.devices[0].id.hex()}/batches",
        tenant.writers[tenant.devices[0].id],
        content=b"\0" * (limit + 1),
    )
    assert response.status_code == 413


def test_the_quota_refuses_what_would_exceed_it(vault: Vault) -> None:
    """A batch that would take usage past the quota is 507 and stores nothing."""
    tenant = vault.tenant(devices=1, quota=40_000)
    writer = tenant.writer()
    response = tenant.append(writer.epoch_batch(b"x", seal=True))
    assert response.status_code == 507
    assert response.json()["error"] == "quota_exceeded"
    assert head(tenant)["next_seq"] is None


def test_a_tombstone_shaped_record_is_refused(tenant: Tenant) -> None:
    """A writer cannot upload a tombstone; only a redaction makes one."""
    writer = tenant.writer()
    batch = writer.epoch_batch(b"x")
    entry = batch[1]
    batch[1] = entry[:84] + rh_of(entry)[:128]
    refused(tenant, batch, 422, "record_malformed")


def test_a_mark_header_without_its_message_is_refused(tenant: Tenant) -> None:
    """A clear record whose length field runs past its end."""
    writer = tenant.writer()
    batch = writer.epoch_batch()
    batch[-1] = header(MARK, tenant.owner.tenant, tenant.devices[0].id, 1, 0, 1) + b"\0\0\xff\xff"
    refused(tenant, batch, 422, "record_malformed")


def test_a_batch_of_the_largest_size_is_stored_whole(tenant: Tenant) -> None:
    """An epoch of 4096 records in one batch (format.md §4.4's maximum) is stored whole and
    comes back record for record, in order: one statement per record would pass Postgres'
    bind-parameter limit long before that."""
    writer = tenant.writer()
    batch = [
        writer.open(),
        *(writer.filler(256) for _ in range(4094)),
        writer.checkpoint(final=True),
    ]
    assert len(batch) == 4096

    response = tenant.append(batch)
    assert response.status_code == 200, response.text

    listed: list[bytes] = []
    cursor = ""
    while True:
        response = tenant.request("GET", f"/records?after={cursor}", tenant.reader)
        assert response.status_code == 200, response.text
        page = api_pb2.RecordPage()
        page.ParseFromString(response.content)
        if not page.records:
            break
        listed += [r.record for r in page.records]
        cursor = page.next_cursor
    assert listed == batch
    stored = head(tenant)
    assert stored["next_seq"] == 4096 and stored["final"] is True
