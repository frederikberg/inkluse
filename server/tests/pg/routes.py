"""
Every route the vault serves, classified once for the isolation and access matrices.

A route the application serves that is missing here fails both matrices'
completeness test, so a new route is closed until someone decides who may call it.

Kinds:
- public: answered without a token
- personal: any signed-in caller, about the caller only (no tenant in the path)
- tenant: inside one tenant; `allowed` names the roles that pass the role check
- operator: subjects in auth.operator_subjects only
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from fastapi import FastAPI

from tests.support.build import now_ms

READER, WRITER, OTHER_WRITER, ADMIN = "reader", "writer", "other_writer", "admin"
TENANT_ROLES = (READER, WRITER, OTHER_WRITER, ADMIN)


@dataclass
class Target:
    """The identifiers a request is built from: one tenant's, or another's."""

    anchor: str
    device: str
    blob: str
    member: str
    sign_in: str
    batch: bytes
    statement: bytes


Request = dict[str, Any]


@dataclass(frozen=True)
class Route:
    """One classified route and how to call it."""

    kind: str
    build: Callable[[Target], Request]
    allowed: frozenset[str] = frozenset()


def _t(target: Target, suffix: str = "") -> str:
    return f"/api/v1/tenants/{target.anchor}{suffix}"


PROTOBUF = {"content-type": "application/x-protobuf"}

ROUTES: dict[str, Route] = {
    "GET /api/health": Route("public", lambda t: {"path": "/api/health"}),
    "GET /api/auth/config": Route("public", lambda t: {"path": "/api/auth/config"}),
    "GET /api/v1/tenants": Route("personal", lambda t: {"path": "/api/v1/tenants"}),
    "POST /api/v1/tenants": Route(
        "personal",
        lambda t: {
            "path": "/api/v1/tenants",
            "json": {
                "invite_code": "unknown",
                "owner_keys": {
                    "ed25519": "A" * 43,
                    "slh_dsa_sha2_192s": "A" * 64,
                    "slh_dsa_shake_192s": "A" * 64,
                },
                "claim": "",
            },
        },
    ),
    "GET /api/v1/tenants/{tenant}": Route(
        "tenant", lambda t: {"path": _t(t)}, frozenset(TENANT_ROLES)
    ),
    "DELETE /api/v1/tenants/{tenant}": Route(
        "tenant", lambda t: {"path": _t(t)}, frozenset({ADMIN})
    ),
    "GET /api/v1/tenants/{tenant}/members": Route(
        "tenant", lambda t: {"path": _t(t, "/members")}, frozenset({ADMIN})
    ),
    "POST /api/v1/tenants/{tenant}/members": Route(
        "tenant",
        lambda t: {
            "path": _t(t, "/members"),
            "json": {"subject": f"m-{uuid.uuid4().hex}", "role": "reader"},
        },
        frozenset({ADMIN}),
    ),
    "DELETE /api/v1/tenants/{tenant}/members/{member}": Route(
        "tenant", lambda t: {"path": _t(t, f"/members/{t.member}")}, frozenset({ADMIN})
    ),
    "POST /api/v1/tenants/{tenant}/streams/{device}/batches": Route(
        "tenant",
        lambda t: {
            "path": _t(t, f"/streams/{t.device}/batches"),
            "content": t.batch,
            "headers": PROTOBUF,
        },
        frozenset({WRITER, ADMIN}),
    ),
    "GET /api/v1/tenants/{tenant}/streams/{device}/head": Route(
        "tenant", lambda t: {"path": _t(t, f"/streams/{t.device}/head")}, frozenset(TENANT_ROLES)
    ),
    "GET /api/v1/tenants/{tenant}/records": Route(
        "tenant", lambda t: {"path": _t(t, "/records")}, frozenset(TENANT_ROLES)
    ),
    "GET /api/v1/tenants/{tenant}/blobs": Route(
        "tenant", lambda t: {"path": _t(t, "/blobs")}, frozenset(TENANT_ROLES)
    ),
    "HEAD /api/v1/tenants/{tenant}/blobs/{blob}": Route(
        "tenant", lambda t: {"path": _t(t, f"/blobs/{t.blob}")}, frozenset(TENANT_ROLES)
    ),
    "GET /api/v1/tenants/{tenant}/blobs/{blob}": Route(
        "tenant", lambda t: {"path": _t(t, f"/blobs/{t.blob}")}, frozenset(TENANT_ROLES)
    ),
    "PUT /api/v1/tenants/{tenant}/blobs/{blob}/chunks/{index}": Route(
        "tenant",
        lambda t: {"path": _t(t, f"/blobs/{t.blob}/chunks/0"), "content": os.urandom(64)},
        frozenset({WRITER, ADMIN}),
    ),
    "POST /api/v1/tenants/{tenant}/blobs/{blob}/complete": Route(
        "tenant",
        lambda t: {
            "path": _t(t, f"/blobs/{t.blob}/complete"),
            "json": {"chunk_count": 1, "ciphertext_hash": "A" * 171},
        },
        frozenset({WRITER, ADMIN}),
    ),
    "POST /api/v1/tenants/{tenant}/import": Route(
        "tenant",
        lambda t: {
            "path": _t(t, "/import"),
            "content": b"",
            "headers": {"content-type": "application/x-tar"},
        },
        frozenset({ADMIN}),
    ),
    "GET /api/v1/tenants/{tenant}/statements": Route(
        "tenant", lambda t: {"path": _t(t, "/statements")}, frozenset(TENANT_ROLES)
    ),
    "GET /api/v1/tenants/{tenant}/statements/{class}/{name}": Route(
        "tenant", lambda t: {"path": _t(t, "/statements/directory/main")}, frozenset(TENANT_ROLES)
    ),
    "PUT /api/v1/tenants/{tenant}/statements/{class}/{name}": Route(
        "tenant",
        lambda t: {
            "path": _t(t, "/statements/directory/main"),
            "content": t.statement,
            "headers": PROTOBUF,
        },
        frozenset({ADMIN}),
    ),
    "GET /api/v1/me/sign-ins": Route("personal", lambda t: {"path": "/api/v1/me/sign-ins"}),
    "POST /api/v1/me/sign-ins/{sign_in}/revoke": Route(
        "personal", lambda t: {"path": f"/api/v1/me/sign-ins/{t.sign_in}/revoke"}
    ),
    "POST /api/v1/admin/invites": Route(
        "operator",
        lambda t: {
            "path": "/api/v1/admin/invites",
            "json": {"quota_bytes": 1, "expires_at": now_ms() + 60_000},
        },
    ),
    "GET /api/v1/admin/invites": Route("operator", lambda t: {"path": "/api/v1/admin/invites"}),
    "DELETE /api/v1/admin/invites/{invite}": Route(
        "operator", lambda t: {"path": f"/api/v1/admin/invites/{uuid.uuid4()}"}
    ),
    "GET /api/v1/admin/tenants": Route("operator", lambda t: {"path": "/api/v1/admin/tenants"}),
    "PATCH /api/v1/admin/tenants/{tenant}": Route(
        "operator",
        lambda t: {"path": f"/api/v1/admin/tenants/{t.anchor}", "json": {"quota_bytes": 1 << 30}},
    ),
}


def served(app: FastAPI) -> set[str]:
    """Every "METHOD path" the application serves, from its generated OpenAPI."""
    return {
        f"{method.upper()} {path}"
        for path, operations in app.openapi()["paths"].items()
        for method in operations
    }
