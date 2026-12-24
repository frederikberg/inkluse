"""Creating tenants by invite and claim, members, and purging (format.md §9.2)."""

from __future__ import annotations

import os

import httpx
import pytest

from inkluse.v1 import statement_pb2
from tests.support.build import Owner, now_ms
from tests.support.issuer import VAULT_URL
from tests.support.world import Tenant, Vault, subject


def error(response: httpx.Response) -> tuple[int, str]:
    """A refusal's status and code."""
    return response.status_code, response.json()["error"]


@pytest.mark.parametrize(
    "spoil",
    ["vault", "issuer", "subject", "expired", "signature", "tenant", "version"],
)
def test_a_claim_that_does_not_hold_is_refused(vault: Vault, spoil: str) -> None:
    """Every field of the claim is checked, and the Ed25519 signature over it."""
    owner, admin = Owner(), subject("admin")
    fields = {
        "vault": "https://other.invalid" if spoil == "vault" else VAULT_URL,
        "issuer": "https://other-issuer.invalid" if spoil == "issuer" else vault.issuer.issuer,
        "subject": "someone-else" if spoil == "subject" else admin,
    }
    claim = owner.claim(
        fields["vault"],
        fields["issuer"],
        fields["subject"],
        not_after_ms=now_ms() - 1 if spoil == "expired" else None,
    )
    if spoil in ("signature", "tenant", "version"):
        message = statement_pb2.Statement()
        message.ParseFromString(claim)
        if spoil == "signature":
            signed_by_stranger = statement_pb2.Statement()
            signed_by_stranger.ParseFromString(
                Owner().statement("claim", "main", 0, message.body, tenant=owner.tenant)
            )
            message.signature = signed_by_stranger.signature
        elif spoil == "tenant":
            message.tenant = os.urandom(16)
        else:
            message.version = 1
        claim = message.SerializeToString()
    response = vault.create(owner, admin, vault.invite(), claim)
    assert error(response)[0] == 422, response.text


def test_a_claim_nonce_is_accepted_once(vault: Vault) -> None:
    """A claim replayed for a second tenant creation is refused."""
    owner, admin = Owner(), subject("admin")
    nonce = os.urandom(16)
    claim = owner.claim(VAULT_URL, vault.issuer.issuer, admin, nonce=nonce)
    assert vault.create(owner, admin, vault.invite(), claim).status_code == 201
    other = Owner()
    replay = other.claim(VAULT_URL, vault.issuer.issuer, admin, nonce=nonce)
    assert error(vault.create(other, admin, vault.invite(), replay)) == (422, "claim_invalid")


def test_invites_are_single_use(vault: Vault) -> None:
    """An unknown or used invite is 403; a second tenant for the same owner is 409."""
    owner, admin = Owner(), subject("admin")
    claim = lambda: owner.claim(VAULT_URL, vault.issuer.issuer, admin)  # noqa: E731
    assert error(vault.create(owner, admin, "no-such-code", claim())) == (403, "invite_invalid")
    code = vault.invite()
    assert vault.create(owner, admin, code, claim()).status_code == 201
    assert error(
        vault.create(Owner(), admin, code, Owner().claim(VAULT_URL, vault.issuer.issuer, admin))
    ) == (403, "invite_invalid")
    assert error(vault.create(owner, admin, vault.invite(), claim())) == (409, "tenant_exists")


def test_the_creator_is_the_first_admin(vault: Vault) -> None:
    """The new tenant lists its creator as admin and carries the invite's quota."""
    tenant = vault.tenant(quota=12345, directory=False)
    listed = vault.request("GET", "/api/v1/tenants", tenant.admin).json()["tenants"]
    summary = tenant.request("GET", "", tenant.admin).json()
    assert listed == [
        {
            "owner_anchor": tenant.owner.anchor.hex(),
            "tenant": tenant.owner.tenant.hex(),
            "created_at": summary["created_at"],
            "role": "admin",
        }
    ]
    assert summary["quota_bytes"] == 12345 and summary["has_directory"] is False


def test_members(vault: Vault) -> None:
    """A subject has one role per tenant; the last admin cannot be removed."""
    tenant = vault.tenant(directory=False)
    assert error(
        tenant.request(
            "POST", "/members", tenant.admin, json={"subject": tenant.reader, "role": "admin"}
        )
    ) == (409, "member_exists")
    assert (
        tenant.request(
            "POST", "/members", tenant.admin, json={"subject": "x", "role": "owner"}
        ).status_code
        == 400
    )
    members = tenant.request("GET", "/members", tenant.admin).json()["members"]
    admin = next(m for m in members if m["subject"] == tenant.admin)
    assert error(tenant.request("DELETE", f"/members/{admin['id']}", tenant.admin)) == (
        409,
        "last_admin",
    )
    reader = next(m for m in members if m["subject"] == tenant.reader)
    assert tenant.request("DELETE", f"/members/{reader['id']}", tenant.admin).status_code == 204
    assert tenant.request("GET", "", tenant.reader).status_code == 404


def purge_statement(tenant: Tenant, nonce: bytes) -> bytes:
    """A valid purge statement."""
    body = statement_pb2.Purge(
        vault=VAULT_URL, wall_time_ms=now_ms(), not_after_ms=now_ms() + 600_000, nonce=nonce
    )
    return tenant.owner.statement("purge", "main", 1, body.SerializeToString())


def test_purge_needs_a_stored_purge_statement(vault: Vault) -> None:
    """DELETE without purge/main is 409; with it the tenant and its rows are gone."""
    tenant = vault.tenant(devices=1)
    assert tenant.append(tenant.writer().epoch_batch(b"x")).status_code == 200
    assert error(tenant.request("DELETE", "", tenant.admin)) == (409, "purge_invalid")
    assert tenant.request("DELETE", "", tenant.reader).status_code == 403
    nonce = os.urandom(16)
    assert tenant.put_statement("purge", "main", purge_statement(tenant, nonce)).status_code == 201
    assert tenant.request("DELETE", "", tenant.admin).status_code == 202
    assert tenant.request("GET", "", tenant.admin).status_code == 404
    assert vault.request("GET", "/api/v1/tenants", tenant.admin).json() == {"tenants": []}


def test_a_purge_nonce_is_accepted_once(vault: Vault) -> None:
    """A tenant re-created under the same owner cannot be purged by the old statement."""
    tenant = vault.tenant(directory=False)
    nonce = os.urandom(16)
    statement = purge_statement(tenant, nonce)
    assert tenant.put_statement("purge", "main", statement).status_code == 201
    assert tenant.request("DELETE", "", tenant.admin).status_code == 202
    claim = tenant.owner.claim(VAULT_URL, vault.issuer.issuer, tenant.admin)
    assert vault.create(tenant.owner, tenant.admin, vault.invite(), claim).status_code == 201
    assert error(tenant.put_statement("purge", "main", statement)) == (422, "purge_invalid")


def test_a_sign_in_without_membership_sees_no_tenant(vault: Vault) -> None:
    """Unknown subjects list nothing and reach no tenant."""
    tenant = vault.tenant(directory=False)
    stranger = subject("stranger")
    assert vault.request("GET", "/api/v1/tenants", stranger).json() == {"tenants": []}
    assert error(tenant.request("GET", "", stranger)) == (404, "tenant_not_found")
