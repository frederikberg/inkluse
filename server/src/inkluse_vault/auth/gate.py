"""
The authentication gate in front of /api.

A pure ASGI middleware, outermost on the application: every path under /api
needs a valid bearer token except PUBLIC_PATHS. A request without one gets 401
with `WWW-Authenticate: Bearer`; a token of a revoked sign-in gets 401
`device_revoked`. A sign-in over its request rate gets 429 with `Retry-After`
before its body is read. The caller is then bound into the ASGI scope's state for the routes
(`caller()`).

Errors carry the API's Error shape; for authentication errors `detail` repeats
the code, which is what native clients compare.
"""

from __future__ import annotations

import json
import math
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass

from fastapi import Request
from starlette.types import ASGIApp, Receive, Scope, Send

from inkluse_vault.auth.sign_ins import DEVICE_NAME_HEADER, SignInRegistry, device_name
from inkluse_vault.auth.tokens import AuthError, InvalidToken, TokenVerifier
from inkluse_vault.config import VaultConfig

# Answered without a token. Exact paths, never prefixes: liveness (the kubelet has
# no token) and the sign-in parameters a native app reads before it has one.
PUBLIC_PATHS = frozenset({"/api/health", "/api/auth/config"})


@dataclass(frozen=True)
class Caller:
    """
    Who a request comes from.

    Attributes:
        subject: The token's `sub`
        issuer: The token's `iss`
        sign_in_id: The sign_ins row the token belongs to
        is_operator: Whether the subject is in auth.operator_subjects
        reads_operator_tenants: Whether the subject is in auth.operator_reader_subjects
    """

    subject: str
    issuer: str
    sign_in_id: uuid.UUID
    is_operator: bool
    reads_operator_tenants: bool


class RateLimited(AuthError):
    """A sign-in over its request rate; `retry_after` is whole seconds, at least 1."""

    status = 429
    detail = "rate_limited"

    def __init__(self, retry_after: int) -> None:
        super().__init__()
        self.retry_after = retry_after


class RateLimiter:
    """A token bucket per sign-in, for a bounded number of sign-ins at once."""

    def __init__(self, per_second: float, burst: float, tracked: int) -> None:
        self._rate = per_second
        self._burst = burst
        self._tracked = tracked
        self._buckets: OrderedDict[uuid.UUID, tuple[float, float]] = OrderedDict()

    def take(self, key: uuid.UUID) -> float:
        """
        Spend one request of `key`'s budget.

        Returns:
            0 when the request is allowed; otherwise the seconds until the bucket holds
            one request again, which nothing was spent for
        """
        now = time.monotonic()
        tokens, at = self._buckets.pop(key, (self._burst, now))
        tokens = min(self._burst, tokens + (now - at) * self._rate)
        allowed = tokens >= 1
        self._buckets[key] = (tokens - 1 if allowed else tokens, now)
        if len(self._buckets) > self._tracked:
            self._buckets.popitem(last=False)
        return 0.0 if allowed else (1 - tokens) / self._rate


class AuthGate:
    """Validates the bearer token, matches it to its sign-in and binds the caller."""

    def __init__(
        self, app: ASGIApp, config: VaultConfig, verifier: TokenVerifier, sign_ins: SignInRegistry
    ) -> None:
        self.app = app
        self.verifier = verifier
        self.sign_ins = sign_ins
        self.operators = config.auth.operators
        self.operator_readers = config.auth.operator_readers
        self.limiter = RateLimiter(
            config.limits.requests_per_second,
            config.limits.request_burst,
            config.limits.rate_limit_tracked_sign_ins,
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Gate one ASGI call."""
        path = scope.get("path", "")
        if scope["type"] != "http" or path in PUBLIC_PATHS or not _under_api(path):
            await self.app(scope, receive, send)
            return
        try:
            token = _bearer_token(scope)
            if token is None:
                raise InvalidToken()
            claims = await self.verifier.verify(token)
            sign_in_id = await self.sign_ins.admit(
                claims, device_name(_header(scope, DEVICE_NAME_HEADER))
            )
            wait = self.limiter.take(sign_in_id)
            if wait:
                raise RateLimited(max(1, math.ceil(wait)))
        except AuthError as exc:
            await _refuse(send, exc)
            return
        subject = str(claims["sub"])
        scope.setdefault("state", {})["caller"] = Caller(
            subject=subject,
            issuer=str(claims["iss"]),
            sign_in_id=sign_in_id,
            is_operator=subject in self.operators,
            reads_operator_tenants=subject in self.operator_readers,
        )
        await self.app(scope, receive, send)


def caller(request: Request) -> Caller:
    """The caller the gate bound (a FastAPI dependency)."""
    bound: Caller = request.state.caller
    return bound


def _under_api(path: str) -> bool:
    """Whether a path is under /api."""
    return path == "/api" or path.startswith("/api/")


def _header(scope: Scope, name: bytes) -> bytes | None:
    """The first value of a request header, if it was sent."""
    for key, value in scope["headers"]:
        if key == name:
            return bytes(value)
    return None


def _bearer_token(scope: Scope) -> str | None:
    """The token of an `Authorization: Bearer ...` header, if there is one."""
    header = _header(scope, b"authorization")
    if header is None:
        return None
    scheme, _, token = header.decode("latin-1").partition(" ")
    if scheme.lower() == "bearer" and token.strip():
        return token.strip()
    return None


async def _refuse(send: Send, error: AuthError) -> None:
    """Answer with the error's status and code."""
    body = json.dumps({"error": error.detail, "detail": error.detail}).encode()
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode()),
    ]
    if error.status == 401:
        headers.append((b"www-authenticate", b"Bearer"))
    if isinstance(error, RateLimited):
        headers.append((b"retry-after", str(error.retry_after).encode()))
    await send({"type": "http.response.start", "status": error.status, "headers": headers})
    await send({"type": "http.response.body", "body": body})
