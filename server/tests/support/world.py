"""
A running vault and tenants on it, driven through the API.

Every tenant is created the way a person creates one: the operator issues an
invite, the owner signs a claim, the admin stores a directory. Each test makes
its own tenants under fresh subjects, so tests share the database without
seeing each other.
"""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass, field
from typing import Any

import httpx
from starlette.testclient import TestClient

from inkluse_vault.config import VaultConfig
from tests.support.build import Device, Owner, Writer, batch, directory_body, hh, now_ms
from tests.support.issuer import OPERATOR_SUBJECT, VAULT_URL, TestIssuer, bearer


def b64(data: bytes) -> str:
    """base64url without padding."""
    import base64

    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    """Decode base64url without padding."""
    import base64

    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def subject(role: str) -> str:
    """A subject no other test uses."""
    return f"{role}-{uuid.uuid4().hex[:12]}"


@dataclass
class Vault:
    """The vault under test and its issuer."""

    client: TestClient
    issuer: TestIssuer
    config: VaultConfig
    postgres: Any

    def headers(self, who: str, **mint: Any) -> dict[str, str]:
        """Request headers acting as a subject."""
        return bearer(self.issuer.mint(who, **mint))

    def request(self, method: str, path: str, who: str | None, **kwargs: Any) -> httpx.Response:
        """A request as `who` (no token for None)."""
        headers = dict(kwargs.pop("headers", {}))
        if who is not None:
            headers.update(self.headers(who))
        return self.client.request(method, path, headers=headers, **kwargs)

    def invite(self, quota: int = 1 << 30) -> str:
        """A fresh invite code."""
        response = self.request(
            "POST",
            "/api/v1/admin/invites",
            OPERATOR_SUBJECT,
            json={"quota_bytes": quota, "expires_at": now_ms() + 3_600_000},
        )
        assert response.status_code == 201, response.text
        code: str = response.json()["code"]
        return code

    def create(self, owner: Owner, admin: str, code: str | None, claim: bytes) -> httpx.Response:
        """POST /api/v1/tenants; without a code when `code` is None."""
        body: dict[str, Any] = {
            "owner_keys": {
                "ed25519": b64(owner.ed25519),
                "slh_dsa_sha2_192s": b64(owner.slh_sha2),
                "slh_dsa_shake_192s": b64(owner.slh_shake),
            },
            "claim": b64(claim),
        }
        if code is not None:
            body["invite_code"] = code
        return self.request("POST", "/api/v1/tenants", admin, json=body)

    def tenant(
        self,
        *,
        devices: int = 1,
        quota: int = 1 << 30,
        directory: bool = True,
        admin: str | None = None,
    ) -> Tenant:
        """
        A new tenant with an admin, a writer per device, a reader, and (unless told
        otherwise) a directory listing its devices. With the operator as `admin` it is
        created without an invite.
        """
        owner = Owner()
        admin = admin or subject("admin")
        claim = owner.claim(VAULT_URL, self.issuer.issuer, admin)
        code = None if admin == OPERATOR_SUBJECT else self.invite(quota)
        response = self.create(owner, admin, code, claim)
        assert response.status_code == 201, response.text
        tenant = Tenant(
            vault=self, owner=owner, admin=admin, devices=[Device() for _ in range(devices)]
        )
        tenant.reader = subject("reader")
        tenant.add_member(tenant.reader, "reader")
        for device in tenant.devices:
            writer = subject("writer")
            tenant.writers[device.id] = writer
            tenant.add_member(writer, f"writer:{device.id.hex()}")
        if directory:
            tenant.put_directory()
        return tenant


@dataclass
class Tenant:
    """A tenant on the vault under test, with its owner keys and members."""

    vault: Vault
    owner: Owner
    admin: str
    devices: list[Device]
    reader: str = ""
    writers: dict[bytes, str] = field(default_factory=dict)
    directory_version: int = 0
    directory_hash: bytes = b""

    @property
    def path(self) -> str:
        """The tenant's API path."""
        return f"/api/v1/tenants/{self.owner.anchor.hex()}"

    def request(self, method: str, suffix: str, who: str | None, **kwargs: Any) -> httpx.Response:
        """A request under the tenant's path."""
        return self.vault.request(method, self.path + suffix, who, **kwargs)

    def add_member(self, who: str, role: str) -> httpx.Response:
        """Attach a subject (as the admin)."""
        response = self.request("POST", "/members", self.admin, json={"subject": who, "role": role})
        assert response.status_code == 201, response.text
        return response

    def put_statement(self, cls: str, name: str, statement: bytes) -> httpx.Response:
        """PUT a statement as the admin."""
        return self.request(
            "PUT",
            f"/statements/{cls}/{name}",
            self.admin,
            content=statement,
            headers={"content-type": "application/x-protobuf"},
        )

    def put_directory(
        self, *, revoked: tuple[Device, ...] = (), generations: tuple[int, ...] = (1,)
    ) -> None:
        """Store the next directory version, listing every device."""
        body = directory_body(
            self.owner,
            self.devices,
            revoked=revoked,
            generations=generations,
            prev=self.directory_hash,
        )
        version = self.directory_version + 1
        response = self.put_statement(
            "directory", "main", self.owner.statement("directory", "main", version, body)
        )
        assert response.status_code == 201, response.text
        self.directory_version, self.directory_hash = version, hh(body)

    def writer(self, index: int = 0) -> Writer:
        """A writer for one of the tenant's devices, pinned to the current directory."""
        return Writer(
            self.devices[index], self.owner.tenant, (self.directory_version, self.directory_hash)
        )

    def append(
        self, records: list[bytes], index: int = 0, who: str | None = None
    ) -> httpx.Response:
        """POST a batch for a device, as its writer unless told otherwise."""
        device = self.devices[index]
        return self.request(
            "POST",
            f"/streams/{device.id.hex()}/batches",
            who or self.writers[device.id],
            content=batch(records),
            headers={"content-type": "application/x-protobuf"},
        )


def random_hex(size: int) -> str:
    """Random bytes as lowercase hex."""
    return os.urandom(size).hex()
