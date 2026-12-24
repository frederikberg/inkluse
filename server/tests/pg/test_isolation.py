"""
Two tenants on one vault, and every route checked against them.

Tenant B stores records, a blob, statements, members and sign-ins. Every role of
tenant A then calls every route with B's identifiers -- B's anchor in the path,
and B's device, blob, member and sign-in ids under A's own anchor -- and B must
be unreachable and, afterwards, exactly as it was.
"""

from __future__ import annotations

import os
from typing import Any

import pytest

from tests.pg.routes import ROUTES, Target, served
from tests.support.build import directory_body
from tests.support.issuer import OPERATOR_SUBJECT
from tests.support.world import Tenant, Vault


def test_every_route_is_classified(vault: Vault) -> None:
    """Nothing the vault serves escapes the matrices."""
    app = vault.client.app
    assert served(app) == set(ROUTES)  # type: ignore[arg-type]


def stocked(vault: Vault, admin: str | None = None) -> Tenant:
    """A tenant with something of everything."""
    tenant = vault.tenant(devices=1, admin=admin)
    writer = tenant.writer()
    assert tenant.append(writer.epoch_batch(b"B's message")).status_code == 200
    blob = os.urandom(16).hex()
    writer_subject = tenant.writers[tenant.devices[0].id]
    assert (
        tenant.request(
            "PUT", f"/blobs/{blob}/chunks/0", writer_subject, content=b"B" * 64
        ).status_code
        == 200
    )
    tenant.blob = blob  # type: ignore[attr-defined]
    return tenant


def target(tenant: Tenant) -> Target:
    """A tenant's identifiers, with a valid next batch and directory statement."""
    members = tenant.request("GET", "/members", tenant.admin).json()["members"]
    sign_ins = tenant.vault.request("GET", "/api/v1/me/sign-ins", tenant.reader).json()["sign_ins"]
    from tests.support.build import batch

    return Target(
        anchor=tenant.owner.anchor.hex(),
        device=tenant.devices[0].id.hex(),
        blob=tenant.blob,  # type: ignore[attr-defined]
        member=next(m["id"] for m in members if m["subject"] == tenant.reader),
        sign_in=sign_ins[0]["id"],
        batch=batch(tenant.writer().epoch_batch(b"intruder")),
        statement=tenant.owner.statement(
            "directory",
            "main",
            tenant.directory_version + 1,
            directory_body(tenant.owner, tenant.devices, prev=tenant.directory_hash),
        ),
    )


def snapshot(tenant: Tenant) -> dict[str, Any]:
    """Everything tenant B's own admin can read of it."""
    r = lambda suffix: tenant.request("GET", suffix, tenant.admin)  # noqa: E731
    return {
        "summary": r("").json(),
        "records": r("/records").content,
        "statements": r("/statements").json(),
        "directory": r("/statements/directory/main").content,
        "members": r("/members").json(),
        "blobs": r("/blobs").json(),
        "head": r(f"/streams/{tenant.devices[0].id.hex()}/head").json(),
        "sign_ins": tenant.vault.request("GET", "/api/v1/me/sign-ins", tenant.reader).json(),
    }


@pytest.fixture()
def pair(vault: Vault) -> tuple[Tenant, Tenant]:
    """Tenant A and a stocked tenant B."""
    return stocked(vault), stocked(vault)


def a_roles(a: Tenant) -> dict[str, str]:
    """Every subject of tenant A, by role."""
    return {"admin": a.admin, "reader": a.reader, "writer": a.writers[a.devices[0].id]}


def test_tenant_a_reaches_nothing_of_tenant_b(vault: Vault, pair: tuple[Tenant, Tenant]) -> None:
    """Every route, as every role of A, with B's anchor: 404 or 403, never B's data."""
    a, b = pair
    before = snapshot(b)
    b_target = target(b)
    checked = 0
    for key, route in ROUTES.items():
        method = key.split(" ", 1)[0]
        for role, who in a_roles(a).items():
            request = route.build(b_target)
            response = vault.request(method, request.pop("path"), who, **request)
            if route.kind == "tenant":
                assert response.status_code == 404, (key, role, response.text)
                if method != "HEAD":
                    assert response.json()["error"] == "tenant_not_found", (key, role)
            elif route.kind == "operator":
                assert response.status_code == 403, (key, role)
            elif key == "POST /api/v1/me/sign-ins/{sign_in}/revoke":
                assert response.status_code == 404, (key, role)
            elif key == "GET /api/v1/tenants":
                assert b.owner.anchor.hex() not in response.text
            elif key == "GET /api/v1/me/sign-ins":
                assert b_target.sign_in not in response.text
            checked += 1
    assert checked == len(ROUTES) * 3
    assert snapshot(b) == before


def test_bs_ids_under_as_anchor_name_nothing_of_b(
    vault: Vault, pair: tuple[Tenant, Tenant]
) -> None:
    """A's own path with B's device, blob and member ids finds A's (empty) rows, not B's."""
    a, b = pair
    before = snapshot(b)
    b_target = target(b)
    device, blob, member = b_target.device, b_target.blob, b_target.member
    head = a.request("GET", f"/streams/{device}/head", a.admin).json()
    assert head == {"gen": None, "epoch": None, "next_seq": None, "final": None, "t": None}
    assert a.request("GET", f"/blobs/{blob}", a.admin).status_code == 404
    assert a.request("HEAD", f"/blobs/{blob}", a.admin).status_code == 404
    assert (
        a.request(
            "POST",
            f"/blobs/{blob}/complete",
            a.admin,
            json={"chunk_count": 1, "ciphertext_hash": "A" * 171},
        ).status_code
        == 422
    )
    assert a.request("DELETE", f"/members/{member}", a.admin).json()["error"] == "member_not_found"
    assert b.owner.anchor.hex() not in a.request("GET", "/records", a.admin).text
    assert snapshot(b) == before


def test_the_operator_reaches_no_tenant_data(vault: Vault, pair: tuple[Tenant, Tenant]) -> None:
    """An operator lists tenants and quotas, but is no member: tenant routes are 404."""
    _, b = pair
    assert b.request("GET", "", OPERATOR_SUBJECT).status_code == 404
    assert b.request("GET", "/records", OPERATOR_SUBJECT).status_code == 404
