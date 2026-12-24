"""Tokens the vault refuses, and sign-ins: listing and revoking (sign-in rules of the API)."""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from tests.support.issuer import AUDIENCE, NATIVE_CLIENT_ID, bearer
from tests.support.world import Vault, subject


@pytest.mark.parametrize(
    "mint",
    [
        {"audience": "someone-else"},
        {"issuer": "https://other-issuer.invalid"},
        {"expires_in": -120},
        {"expires_in": 2 * 86400},
        {"signing_key": "foreign"},
    ],
    ids=["audience", "issuer", "expired", "lifetime", "key"],
)
def test_tokens_that_do_not_pass_are_401(vault: Vault, mint: dict[str, object]) -> None:
    """Audience, issuer, expiry, the lifetime ceiling and the issuer's keys are checked."""
    if mint.get("signing_key") == "foreign":
        mint = {"signing_key": rsa.generate_private_key(public_exponent=65537, key_size=2048)}
    token = vault.issuer.mint(subject("caller"), **mint)  # type: ignore[arg-type]
    response = vault.client.get("/api/v1/tenants", headers=bearer(token))
    assert response.status_code == 401
    assert response.json()["error"] == "not_authenticated"


def test_a_revoked_sign_in_is_refused(vault: Vault) -> None:
    """Revoking the current sign-in makes its next request 401 device_revoked."""
    who = subject("person")
    token = vault.issuer.mint(who)
    assert (
        vault.client.post("/api/v1/me/sign-ins/current/revoke", headers=bearer(token)).status_code
        == 204
    )
    response = vault.client.get("/api/v1/tenants", headers=bearer(vault.issuer.mint(who)))
    assert (response.status_code, response.json()["error"]) == (401, "device_revoked")


def test_native_sign_ins_are_listed_by_name_and_revoked_one_at_a_time(vault: Vault) -> None:
    """Each native sign-in is its own row; revoking one leaves the others."""
    who = subject("person")
    phone = {"azp": NATIVE_CLIENT_ID}
    # With the default handle claim (sub) one person's native sign-ins are one row,
    # so the machine sign-in is the second one here.
    native = bearer(vault.issuer.mint(who, extra=phone)) | {"x-device-name": "Phone\x07 of mine"}
    machine = bearer(vault.issuer.mint(who))
    assert vault.client.get("/api/v1/tenants", headers=native).status_code == 200
    listed = vault.client.get("/api/v1/me/sign-ins", headers=machine).json()["sign_ins"]
    assert sorted((s["kind"], s.get("device_name"), s["current"]) for s in listed) == [
        ("machine", None, True),
        ("native", "Phone of mine", False),
    ]
    native_id = next(s["id"] for s in listed if s["kind"] == "native")
    assert (
        vault.client.post(f"/api/v1/me/sign-ins/{native_id}/revoke", headers=machine).status_code
        == 204
    )
    assert vault.client.get("/api/v1/tenants", headers=native).status_code == 401
    assert vault.client.get("/api/v1/tenants", headers=machine).status_code == 200


def test_another_persons_sign_in_cannot_be_revoked(vault: Vault) -> None:
    """A sign-in id of someone else's is 404 and stays usable."""
    victim, attacker = subject("victim"), subject("attacker")
    victim_token = vault.issuer.mint(victim)
    vault.client.get("/api/v1/tenants", headers=bearer(victim_token))
    victim_id = vault.client.get("/api/v1/me/sign-ins", headers=bearer(victim_token)).json()[
        "sign_ins"
    ][0]["id"]
    response = vault.client.post(
        f"/api/v1/me/sign-ins/{victim_id}/revoke", headers=bearer(vault.issuer.mint(attacker))
    )
    assert response.status_code == 404
    assert vault.client.get("/api/v1/tenants", headers=bearer(victim_token)).status_code == 200
    assert AUDIENCE


def test_a_browser_sign_in_returns_after_a_fresh_authentication(vault: Vault) -> None:
    """A revoked browser entry refuses tokens authenticated before the revocation only."""
    import time

    who = subject("person")
    before = bearer(vault.issuer.mint(who, extra={"auth_time": int(time.time()) - 60}))
    assert (
        vault.client.post("/api/v1/me/sign-ins/current/revoke", headers=before).status_code == 204
    )
    assert vault.client.get("/api/v1/tenants", headers=before).status_code == 401
    after = bearer(vault.issuer.mint(who, extra={"auth_time": int(time.time()) + 1}))
    assert vault.client.get("/api/v1/tenants", headers=after).status_code == 200
