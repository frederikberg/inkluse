"""Statements: the checks before storing (format.md §9), and redaction (§8)."""

from __future__ import annotations

import os

import pytest

from inkluse.v1 import api_pb2, statement_pb2
from tests.support.build import Owner, directory_body, hh, now_ms
from tests.support.issuer import VAULT_URL
from tests.support.world import Tenant, Vault


@pytest.fixture()
def tenant(vault: Vault) -> Tenant:
    """A tenant with one device and a directory."""
    return vault.tenant(devices=1)


def refused(response_status: int, response_json: dict[str, str], status: int, code: str) -> None:
    """Assert a refusal's status and code."""
    assert (response_status, response_json.get("error")) == (status, code)


def put(tenant: Tenant, cls: str, name: str, statement: bytes) -> tuple[int, dict[str, str]]:
    """PUT a statement; the status and the JSON body (empty when there is none)."""
    response = tenant.put_statement(cls, name, statement)
    return response.status_code, response.json() if response.content else {}


def next_directory(tenant: Tenant, **overrides: bytes) -> bytes:
    """The body of the tenant's next directory version."""
    return directory_body(
        tenant.owner, tenant.devices, prev=overrides.get("prev", tenant.directory_hash)
    )


def test_versions_grow_by_exactly_one(tenant: Tenant) -> None:
    """A directory version that is not the current one plus 1 is 409; the next one stores."""
    body = next_directory(tenant)
    for version in (tenant.directory_version, tenant.directory_version + 2):
        refused(
            *put(
                tenant,
                "directory",
                "main",
                tenant.owner.statement("directory", "main", version, body),
            ),
            409,
            "version_not_next",
        )
    tenant.put_directory()
    assert tenant.directory_version == 2


def test_a_signature_by_another_key_is_refused(tenant: Tenant) -> None:
    """Only the owner's Ed25519 key signs statements."""
    stranger = Owner()
    statement = stranger.statement(
        "directory", "main", 2, next_directory(tenant), tenant=tenant.owner.tenant
    )
    refused(*put(tenant, "directory", "main", statement), 422, "signature_invalid")


def test_a_tampered_body_is_refused(tenant: Tenant) -> None:
    """The signature covers H2(body)."""
    message = statement_pb2.Statement()
    message.ParseFromString(tenant.owner.statement("directory", "main", 2, next_directory(tenant)))
    message.body += b"\x28\x01"
    refused(
        *put(tenant, "directory", "main", message.SerializeToString()), 422, "signature_invalid"
    )


def test_envelope_must_match_the_path(tenant: Tenant) -> None:
    """Tenant, class and name in the statement are the path's."""
    body = next_directory(tenant)
    other_tenant = tenant.owner.statement("directory", "main", 2, body, tenant=os.urandom(16))
    refused(*put(tenant, "directory", "main", other_tenant), 400, "statement_mismatch")
    refused(
        *put(tenant, "purge", "main", tenant.owner.statement("directory", "main", 2, body)),
        400,
        "statement_mismatch",
    )
    refused(
        *put(tenant, "directory", "other", tenant.owner.statement("directory", "other", 1, body)),
        400,
        "statement_mismatch",
    )


def test_a_body_that_does_not_parse_is_refused(tenant: Tenant) -> None:
    """A signed body that is not its class's message is 422."""
    refused(
        *put(
            tenant, "directory", "main", tenant.owner.statement("directory", "main", 2, b"\xff\xff")
        ),
        422,
        "body_invalid",
    )


def test_a_directory_must_continue_the_chain_and_name_the_owner(tenant: Tenant) -> None:
    """prev_hash names the previous version; the owner keys are the tenant's."""
    wrong_prev = next_directory(tenant, prev=bytes(128))
    refused(
        *put(
            tenant, "directory", "main", tenant.owner.statement("directory", "main", 2, wrong_prev)
        ),
        422,
        "body_invalid",
    )
    short_key = statement_pb2.Directory()
    short_key.ParseFromString(next_directory(tenant))
    short_key.devices[0].keys.ed25519 = b"\0" * 31
    short = tenant.owner.statement("directory", "main", 2, short_key.SerializeToString())
    refused(*put(tenant, "directory", "main", short), 422, "body_invalid")
    other_owner = directory_body(Owner(), tenant.devices, prev=tenant.directory_hash)
    refused(
        *put(
            tenant, "directory", "main", tenant.owner.statement("directory", "main", 2, other_owner)
        ),
        422,
        "body_invalid",
    )


def test_statements_are_served_exactly_as_stored(tenant: Tenant) -> None:
    """Every version stays readable; the index lists the current one."""
    first = tenant.request("GET", "/statements/directory/main?version=1", tenant.reader).content
    tenant.put_directory()
    current = tenant.request("GET", "/statements/directory/main", tenant.reader)
    assert current.status_code == 200 and current.content != first
    parsed = statement_pb2.Statement()
    parsed.ParseFromString(first)
    assert parsed.version == 1
    index = tenant.request("GET", "/statements", tenant.reader).json()
    assert index == {"statements": [{"class": "directory", "name": "main", "version": 2}]}
    assert tenant.request("GET", "/statements?class=purge", tenant.reader).json() == {
        "statements": []
    }
    assert tenant.request("GET", "/statements/purge/main", tenant.reader).status_code == 404


def redaction(
    tenant: Tenant,
    name: str,
    targets: list[tuple[bytes, int, int, int, bytes]],
    blobs: tuple[bytes, ...] = (),
) -> bytes:
    """A signed redaction statement."""
    body = statement_pb2.Redaction(
        wall_time_ms=now_ms(), note_gen=1, sealed_note=os.urandom(64), blob_ids=list(blobs)
    )
    for device, gen, epoch, seq, body_hash in targets:
        body.targets.add(device=device, gen=gen, epoch=epoch, seq=seq, body_hash=body_hash)
    return tenant.owner.statement("redaction", name, 1, body.SerializeToString())


def test_a_redaction_turns_its_target_into_a_tombstone(vault: Vault, tenant: Tenant) -> None:
    """The entry is served as header ‖ H2(body); repeating the original batch is still
    recognised as stored; usage drops."""
    writer = tenant.writer()
    batch = writer.epoch_batch(b"secret one", b"keep")
    assert tenant.append(batch).status_code == 200
    used = tenant.request("GET", "", tenant.reader).json()["used_bytes"]
    entry = batch[1]
    target = (tenant.devices[0].id, 1, 0, 1, hh(entry[84:]))
    statement = redaction(tenant, "1", [target])
    assert put(tenant, "redaction", "1", statement) == (201, {})

    page = api_pb2.RecordPage()
    page.ParseFromString(tenant.request("GET", "/records", tenant.reader).content)
    served = page.records[1]
    assert served.WhichOneof("content") == "tombstone"
    assert (served.tombstone.header, served.tombstone.body_hash) == (entry[:84], hh(entry[84:]))
    assert page.records[2].record == batch[2]
    assert tenant.append(batch).status_code == 200
    summary = tenant.request("GET", "", tenant.reader).json()
    assert summary["redactions"] == 1
    assert summary["used_bytes"] == used + len(statement) - (len(entry) - 212)


def test_a_redaction_with_another_body_hash_is_refused(tenant: Tenant) -> None:
    """The vault refuses a target whose H2(body) differs from what it stores."""
    writer = tenant.writer()
    batch = writer.epoch_batch(b"x")
    assert tenant.append(batch).status_code == 200
    wrong = (tenant.devices[0].id, 1, 0, 1, bytes(128))
    refused(
        *put(tenant, "redaction", "1", redaction(tenant, "1", [wrong])), 422, "redaction_mismatch"
    )
    not_an_entry = (tenant.devices[0].id, 1, 0, 0, hh(batch[0][84:]))
    refused(
        *put(tenant, "redaction", "1", redaction(tenant, "1", [not_an_entry])),
        422,
        "redaction_mismatch",
    )
    nowhere = (tenant.devices[0].id, 1, 5, 1, bytes(128))
    refused(
        *put(tenant, "redaction", "1", redaction(tenant, "1", [nowhere])), 422, "redaction_mismatch"
    )
    page = api_pb2.RecordPage()
    page.ParseFromString(tenant.request("GET", "/records", tenant.reader).content)
    assert all(r.WhichOneof("content") == "record" for r in page.records)


def test_redactions_take_the_next_free_name(tenant: Tenant) -> None:
    """Names are 1, 2, … contiguous, each at version 1."""
    refused(*put(tenant, "redaction", "2", redaction(tenant, "2", [])), 409, "redaction_not_next")
    assert put(tenant, "redaction", "1", redaction(tenant, "1", []))[0] == 201
    refused(*put(tenant, "redaction", "1", redaction(tenant, "1", [])), 409, "redaction_not_next")
    assert put(tenant, "redaction", "2", redaction(tenant, "2", []))[0] == 201


def purge(
    tenant: Tenant,
    *,
    vault: str = VAULT_URL,
    not_after: int | None = None,
    wall: int | None = None,
    nonce: bytes | None = None,
) -> bytes:
    """A signed purge statement."""
    wall_time = now_ms() if wall is None else wall
    body = statement_pb2.Purge(
        vault=vault,
        wall_time_ms=wall_time,
        not_after_ms=wall_time + 3_600_000 if not_after is None else not_after,
        nonce=os.urandom(16) if nonce is None else nonce,
    )
    return tenant.owner.statement("purge", "main", 1, body.SerializeToString())


def test_a_purge_must_name_this_vault_and_not_have_expired(tenant: Tenant) -> None:
    """A purge made for another host, expired, or over 7 days is refused."""
    refused(
        *put(tenant, "purge", "main", purge(tenant, vault="https://other.invalid")),
        422,
        "purge_invalid",
    )
    refused(
        *put(tenant, "purge", "main", purge(tenant, not_after=now_ms() - 1)), 422, "purge_invalid"
    )
    week = 7 * 24 * 3600 * 1000
    refused(
        *put(
            tenant,
            "purge",
            "main",
            purge(tenant, not_after=now_ms() + week + 60_000, wall=now_ms()),
        ),
        422,
        "purge_invalid",
    )
    refused(
        *put(tenant, "purge", "main", purge(tenant, wall=now_ms() + 3_600_000)),
        422,
        "purge_invalid",
    )


def test_only_the_admin_stores_statements(tenant: Tenant) -> None:
    """A reader or writer storing a statement is 403."""
    statement = tenant.owner.statement("directory", "main", 2, next_directory(tenant))
    for who in (tenant.reader, tenant.writers[tenant.devices[0].id]):
        response = tenant.request("PUT", "/statements/directory/main", who, content=statement)
        assert response.status_code == 403
