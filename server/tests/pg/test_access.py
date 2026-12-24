"""
Every role against every route: who passes the role check and who is refused.

An operator reader subject is checked on two tenants: one an operator administers,
where it passes exactly where a reader does, and one of anyone else, where it is a
stranger.

Writing as a device has two edges beyond the role: the admin writes as any device the
current directory lists as active without a writer role, and nobody, admin included,
writes as a device the directory does not list.

A refusal is asserted by its code (role_forbidden, operator_only, tenant_not_found,
or 401 without a token); a pass by the absence of those, since an allowed call may
still fail on its content (a conflict, an invalid body).
"""

from __future__ import annotations

import os
import uuid

import httpx
import pytest

from tests.pg.routes import ADMIN, OTHER_WRITER, READER, ROUTES, WRITER, Target
from tests.pg.test_isolation import stocked, target
from tests.support.build import Device, Writer, batch, hh
from tests.support.issuer import OPERATOR_READER_SUBJECT, OPERATOR_SUBJECT
from tests.support.world import Tenant, Vault, b64, subject

# The device of the matrix's second writer, which the directory does not list.
UNLISTED = bytes.fromhex("ab" * 16)

REFUSALS = {"role_forbidden", "operator_only", "tenant_not_found", "not_authenticated"}


def stocked_world(vault: Vault, admin: str | None = None) -> tuple[Tenant, Target]:
    """A stocked tenant with a second device, and its identifiers."""
    tenant = stocked(vault, admin)
    other = subject("other-writer")
    tenant.add_member(other, f"writer:{UNLISTED.hex()}")
    tenant.other_writer = other  # type: ignore[attr-defined]
    ids = target(tenant)
    # Ids nobody has: the admin passing the member route must not remove the reader,
    # nor any caller revoke its own sign-in, before the routes after it are called.
    ids.sign_in = str(uuid.uuid4())
    ids.member = str(uuid.uuid4())
    return tenant, ids


@pytest.fixture(scope="module")
def world(vault: Vault) -> tuple[Tenant, Target]:
    """A stocked tenant whose admin is no operator."""
    return stocked_world(vault)


@pytest.fixture(scope="module")
def operator_world(vault: Vault) -> tuple[Tenant, Target]:
    """A stocked tenant the operator created without an invite and administers."""
    return stocked_world(vault, OPERATOR_SUBJECT)


def callers(tenant: Tenant) -> dict[str, str | None]:
    """Every kind of caller, by name."""
    return {
        "anonymous": None,
        "stranger": subject("stranger"),
        READER: tenant.reader,
        WRITER: tenant.writers[tenant.devices[0].id],
        OTHER_WRITER: tenant.other_writer,  # type: ignore[attr-defined]
        ADMIN: tenant.admin,
        "operator": OPERATOR_SUBJECT,
        "operator_reader": OPERATOR_READER_SUBJECT,
    }


def expected_to_pass(kind: str, allowed: frozenset[str], caller: str) -> bool:
    """Whether a caller passes a route's role check."""
    if kind == "public":
        return True
    if caller == "anonymous":
        return False
    if kind == "personal":
        return True
    if kind == "operator":
        return caller == "operator"
    return caller in allowed


def outcomes(
    vault: Vault,
    world: tuple[Tenant, Target],
    key: str,
    who_is: dict[str, str | None],
    strangers: tuple[str, ...],
) -> dict[str, bool]:
    """
    Whether each caller passes one route's role check; a HEAD's bodiless 404 counts
    as a refusal for the callers named in `strangers`.
    """
    tenant, ids = world
    route = ROUTES[key]
    method = key.split(" ", 1)[0]
    outcome = {}
    for name, who in who_is.items():
        request = route.build(ids)
        response = vault.request(method, request.pop("path"), who, **request)
        if method == "HEAD":
            refused = response.status_code in (401, 403) or (
                response.status_code == 404 and name in strangers
            )
        else:
            body = (
                response.json()
                if response.headers.get("content-type") == "application/json"
                else {}
            )
            refused = isinstance(body, dict) and body.get("error") in REFUSALS
            assert refused == (response.status_code in (401, 403, 404) and refused), (
                name,
                response.text,
            )
        outcome[name] = not refused
    return outcome


@pytest.mark.parametrize("key", sorted(ROUTES))
def test_access(vault: Vault, world: tuple[Tenant, Target], key: str) -> None:
    """Each caller of one route passes exactly when the matrix says so."""
    route = ROUTES[key]
    outcome = outcomes(
        vault, world, key, callers(world[0]), ("stranger", "operator", "operator_reader")
    )
    expected = {name: expected_to_pass(route.kind, route.allowed, name) for name in outcome}
    expected["operator_reader"] = expected["stranger"]
    assert outcome == expected


@pytest.mark.parametrize("key", sorted(ROUTES))
def test_an_operator_reader_reads_an_operators_tenant(
    vault: Vault, operator_world: tuple[Tenant, Target], key: str
) -> None:
    """On a tenant an operator administers, the operator reader subject is a reader."""
    route = ROUTES[key]
    outcome = outcomes(
        vault,
        operator_world,
        key,
        {
            READER: operator_world[0].reader,
            "operator_reader": OPERATOR_READER_SUBJECT,
            "stranger": subject("stranger"),
        },
        ("stranger",),
    )
    assert (
        outcome["operator_reader"]
        == outcome[READER]
        == expected_to_pass(route.kind, route.allowed, READER)
    )
    assert outcome["stranger"] == expected_to_pass(route.kind, route.allowed, "stranger")


def start_blob(tenant: Tenant, who: str | None, device: bytes | None) -> httpx.Response:
    """PUT chunk 0 of a new blob, for `device` when one is named."""
    return tenant.request(
        "PUT",
        f"/blobs/{os.urandom(16).hex()}/chunks/0",
        who,
        content=os.urandom(64),
        params={"device": device.hex()} if device is not None else {},
    )


def answer(response: httpx.Response) -> tuple[int, str | None]:
    """A response's status and error code."""
    body = response.json()
    return response.status_code, body.get("error") if isinstance(body, dict) else None


def test_the_creator_writes_as_the_device_it_enrolled(vault: Vault) -> None:
    """With its admin role alone, the creating sign-in appends and uploads for its device."""
    tenant = vault.tenant(devices=1)
    device = tenant.devices[0].id
    members = tenant.request("GET", "/members", tenant.admin).json()["members"]
    assert [m["role"] for m in members if m["subject"] == tenant.admin] == ["admin"]

    appended = tenant.append(tenant.writer().epoch_batch(b"from the phone"), who=tenant.admin)
    assert appended.status_code == 200, appended.text
    blob, chunk = os.urandom(16).hex(), os.urandom(100)
    stored = tenant.request(
        "PUT",
        f"/blobs/{blob}/chunks/0",
        tenant.admin,
        content=chunk,
        params={"device": device.hex()},
    )
    assert stored.status_code == 200, stored.text
    completed = tenant.request(
        "POST",
        f"/blobs/{blob}/complete",
        tenant.admin,
        json={"chunk_count": 1, "ciphertext_hash": b64(hh(chunk))},
    )
    assert completed.status_code == 200, completed.text
    assert completed.json()["device"] == device.hex()


def test_who_starts_a_blob_for_a_listed_device(world: tuple[Tenant, Target]) -> None:
    """Naming the device: its writer and the admin start a blob, nobody else does."""
    tenant, _ = world
    device = tenant.devices[0].id
    outcome = {
        name: answer(start_blob(tenant, who, device)) for name, who in callers(tenant).items()
    }
    assert outcome == {
        "anonymous": (401, "not_authenticated"),
        "stranger": (404, "tenant_not_found"),
        READER: (403, "role_forbidden"),
        WRITER: (200, None),
        OTHER_WRITER: (403, "role_forbidden"),
        ADMIN: (200, None),
        "operator": (404, "tenant_not_found"),
        "operator_reader": (404, "tenant_not_found"),
    }
    assert answer(start_blob(tenant, tenant.admin, None)) == (400, "invalid_request")


def test_nobody_writes_as_an_unlisted_device(world: tuple[Tenant, Target]) -> None:
    """A device the directory does not list: refused for the admin and its own writer."""
    tenant, _ = world
    refused = (422, "device_not_active")
    other = tenant.other_writer  # type: ignore[attr-defined]
    assert answer(start_blob(tenant, tenant.admin, UNLISTED)) == refused
    assert answer(start_blob(tenant, other, UNLISTED)) == refused
    assert answer(start_blob(tenant, other, None)) == refused
    assert answer(start_blob(tenant, tenant.reader, UNLISTED)) == (403, "role_forbidden")

    stranger = Device()
    records = Writer(
        stranger, tenant.owner.tenant, (tenant.directory_version, tenant.directory_hash)
    ).epoch_batch(b"not enrolled")
    appended = tenant.request(
        "POST",
        f"/streams/{stranger.id.hex()}/batches",
        tenant.admin,
        content=batch(records),
        headers={"content-type": "application/x-protobuf"},
    )
    assert answer(appended) == refused
