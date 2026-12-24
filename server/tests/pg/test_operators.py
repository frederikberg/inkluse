"""
What operators and operator reader subjects reach (auth.operator_subjects,
auth.operator_reader_subjects); the route by route matrix is test_access.py.
"""

from __future__ import annotations

import time

import httpx

from inkluse.v1 import api_pb2
from tests.support.build import Owner, now_ms
from tests.support.issuer import OPERATOR_READER_SUBJECT, OPERATOR_SUBJECT, VAULT_URL
from tests.support.world import Tenant, Vault, subject


def listed(vault: Vault, who: str) -> dict[str, dict[str, object]]:
    """The caller's listTenants entries, by owner anchor."""
    response = vault.request("GET", "/api/v1/tenants", who)
    assert response.status_code == 200, response.text
    return {t["owner_anchor"]: t for t in response.json()["tenants"]}


def records(tenant: Tenant, who: str) -> httpx.Response:
    """GET /records as `who`."""
    return tenant.request("GET", "/records", who)


def test_an_operator_creates_a_tenant_without_an_invite(vault: Vault) -> None:
    """The operator's tenant has the configured quota; anyone else needs a code."""
    tenant = vault.tenant(admin=OPERATOR_SUBJECT, directory=False)
    summary = tenant.request("GET", "", OPERATOR_SUBJECT).json()
    assert summary["quota_bytes"] == vault.config.auth.operator_quota_bytes

    owner, someone = Owner(), subject("admin")
    response = vault.create(
        owner, someone, None, owner.claim(VAULT_URL, vault.issuer.issuer, someone)
    )
    assert (response.status_code, response.json()["error"]) == (403, "invite_invalid")


def pending(vault: Vault) -> dict[str, dict[str, object]]:
    """The operator's listing of invites that can still be used, by id."""
    response = vault.request("GET", "/api/v1/admin/invites", OPERATOR_SUBJECT)
    assert response.status_code == 200, response.text
    return {i["id"]: i for i in response.json()["invites"]}


def make_invite(vault: Vault, note: str | None, lasts_ms: int = 3_600_000) -> tuple[str, str]:
    """A new invite as (id, code); the id is the one the listing gained."""
    before = set(pending(vault))
    body: dict[str, object] = {"quota_bytes": 1 << 20, "expires_at": now_ms() + lasts_ms}
    if note is not None:
        body["note"] = note
    response = vault.request("POST", "/api/v1/admin/invites", OPERATOR_SUBJECT, json=body)
    assert response.status_code == 201, response.text
    (invite_id,) = set(pending(vault)) - before
    return invite_id, response.json()["code"]


def redeem(vault: Vault, code: str) -> httpx.Response:
    """Create an archive with `code`, as a new person."""
    owner, someone = Owner(), subject("invitee")
    return vault.create(owner, someone, code, owner.claim(VAULT_URL, vault.issuer.issuer, someone))


def test_the_operator_lists_the_invites_that_can_still_be_used_and_never_a_code(
    vault: Vault,
) -> None:
    """A listed invite has its quota, times and note; used, expired, cancelled ones are gone."""
    kept, kept_code = make_invite(vault, "for Anna")
    used, used_code = make_invite(vault, None)
    gone, gone_code = make_invite(vault, "wrong person")
    short, _ = make_invite(vault, None, lasts_ms=1000)
    assert redeem(vault, used_code).status_code == 201
    time.sleep(1.2)

    cancelled = vault.request("DELETE", f"/api/v1/admin/invites/{gone}", OPERATOR_SUBJECT)
    assert cancelled.status_code == 204

    listing = vault.request("GET", "/api/v1/admin/invites", OPERATOR_SUBJECT)
    listed = {i["id"]: i for i in listing.json()["invites"]}
    assert kept in listed and not {used, gone, short} & set(listed)
    assert listed[kept]["note"] == "for Anna"
    assert listed[kept]["quota_bytes"] == 1 << 20
    assert 0 < listed[kept]["expires_at"] - listed[kept]["created_at"] <= 3_600_000
    assert all("code" not in i for i in listed.values())
    assert not any(code in listing.text for code in (kept_code, used_code, gone_code))

    refused = redeem(vault, gone_code)
    assert (refused.status_code, refused.json()["error"]) == (403, "invite_invalid")
    assert redeem(vault, kept_code).status_code == 201


def test_only_an_invite_that_can_still_be_used_is_cancelled(vault: Vault) -> None:
    """A used, a cancelled, an unknown and a malformed invite id are 404; others cannot cancel."""
    invite_id, code = make_invite(vault, None)
    other = subject("other")
    refused = vault.request("DELETE", f"/api/v1/admin/invites/{invite_id}", other)
    assert (refused.status_code, refused.json()["error"]) == (403, "operator_only")
    assert invite_id in pending(vault)

    assert redeem(vault, code).status_code == 201
    for target in (invite_id, "00000000-0000-0000-0000-000000000000", "not-an-id"):
        response = vault.request("DELETE", f"/api/v1/admin/invites/{target}", OPERATOR_SUBJECT)
        assert (response.status_code, response.json()["error"]) == (404, "invite_not_found")

    second, _ = make_invite(vault, None)
    assert (
        vault.request("DELETE", f"/api/v1/admin/invites/{second}", OPERATOR_SUBJECT).status_code
        == 204
    )
    again = vault.request("DELETE", f"/api/v1/admin/invites/{second}", OPERATOR_SUBJECT)
    assert again.status_code == 404


def test_an_operator_reader_reads_what_a_reader_reads(vault: Vault) -> None:
    """Same records as a member reader, listed as reader, and nothing it may write."""
    tenant = vault.tenant(admin=OPERATOR_SUBJECT)
    assert tenant.append(tenant.writer().epoch_batch(b"sealed")).status_code == 200
    assert (
        records(tenant, OPERATOR_READER_SUBJECT).content == records(tenant, tenant.reader).content
    )
    entry = listed(vault, OPERATOR_READER_SUBJECT)[tenant.owner.anchor.hex()]
    assert entry["role"] == "reader"
    assert tenant.owner.anchor.hex() not in listed(vault, subject("stranger"))
    refused = tenant.append(tenant.writer().epoch_batch(b"x"), who=OPERATOR_READER_SUBJECT)
    assert (refused.status_code, refused.json()["error"]) == (403, "role_forbidden")
    members = tenant.request("GET", "/members", OPERATOR_READER_SUBJECT)
    assert (members.status_code, members.json()["error"]) == (403, "role_forbidden")


def test_the_rule_follows_the_admins_on_each_request(vault: Vault) -> None:
    """A tenant reads as an operator's while an operator is its admin, and only then."""
    tenant = vault.tenant(directory=False)
    anchor = tenant.owner.anchor.hex()
    assert records(tenant, OPERATOR_READER_SUBJECT).status_code == 404
    assert anchor not in listed(vault, OPERATOR_READER_SUBJECT)

    tenant.add_member(OPERATOR_SUBJECT, "admin")
    assert records(tenant, OPERATOR_READER_SUBJECT).status_code == 200
    assert anchor in listed(vault, OPERATOR_READER_SUBJECT)

    members = tenant.request("GET", "/members", tenant.admin).json()["members"]
    operator = next(m for m in members if m["subject"] == OPERATOR_SUBJECT)
    assert tenant.request("DELETE", f"/members/{operator['id']}", tenant.admin).status_code == 204
    assert records(tenant, OPERATOR_READER_SUBJECT).status_code == 404
    assert anchor not in listed(vault, OPERATOR_READER_SUBJECT)


def test_an_operator_as_reader_is_not_an_operators_tenant(vault: Vault) -> None:
    """Only an operator admin opens a tenant to operator readers, not an operator reader."""
    tenant = vault.tenant(directory=False)
    tenant.add_member(OPERATOR_SUBJECT, "reader")
    assert records(tenant, OPERATOR_READER_SUBJECT).status_code == 404


def test_a_membership_of_an_operator_reader_counts_over_the_rule(vault: Vault) -> None:
    """A writer membership on an operator's tenant is listed once, as writer, and writes."""
    tenant = vault.tenant(admin=OPERATOR_SUBJECT, devices=2)
    device = tenant.devices[1].id.hex()
    members = tenant.request("GET", "/members", OPERATOR_SUBJECT).json()["members"]
    writer = next(m for m in members if m["role"] == f"writer:{device}")
    assert tenant.request("DELETE", f"/members/{writer['id']}", OPERATOR_SUBJECT).status_code == 204
    tenant.add_member(OPERATOR_READER_SUBJECT, f"writer:{device}")
    response = vault.request("GET", "/api/v1/tenants", OPERATOR_READER_SUBJECT).json()["tenants"]
    mine = [t for t in response if t["owner_anchor"] == tenant.owner.anchor.hex()]
    assert [t["role"] for t in mine] == [f"writer:{device}"]
    appended = tenant.append(tenant.writer(1).epoch_batch(b"x"), 1, OPERATOR_READER_SUBJECT)
    assert appended.status_code == 200, appended.text


def test_records_without_a_device(vault: Vault) -> None:
    """not_device leaves that device's records out of the page."""
    tenant = vault.tenant(devices=2)
    first = tenant.writer(0).epoch_batch(b"mine")
    second = tenant.writer(1).epoch_batch(b"theirs")
    assert tenant.append(first, 0).status_code == 200
    assert tenant.append(second, 1).status_code == 200
    response = tenant.request(
        "GET", f"/records?not_device={tenant.devices[0].id.hex()}", tenant.reader
    )
    assert response.status_code == 200, response.text
    page = api_pb2.RecordPage()
    page.ParseFromString(response.content)
    assert [r.record for r in page.records] == second
    assert tenant.request("GET", "/records?not_device=xyz", tenant.reader).status_code == 400
