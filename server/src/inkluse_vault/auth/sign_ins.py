"""
Which sign-in a request comes from, and whether it may still be used.

The identity provider authenticates; this decides whether one particular
sign-in of a subject is still allowed. Every request past the token check is
matched to a sign_ins row, created on first sight:

- **native**: a token whose `azp` or `client_id` is auth.native_client_id. Its
  handle is the value of auth.native_handle_claim, narrowed to the first group of
  auth.native_handle_pattern when one is set. A native token without a match is
  refused (DeviceUnrecognised) rather than let through unlisted.
- **browser**: an ID token, as an authenticating proxy forwards it (one carrying
  `auth_time` or `sid`). One entry per subject: a proxy's sessions cannot be told
  apart reliably, so a person's browsers are revoked together.
- **machine**: any other token, by subject: a client-credentials client mints a
  new provider session for every token, so nothing narrower stays the same.

A revoked native or machine sign-in is refused for good (DeviceRevoked, the 401
every client treats as signed out). A revoked browser entry refuses every token
authenticated (`auth_time`, else `iat`) at or before the revocation; a fresh
sign-in at the identity provider reinstates it.

Results are remembered for auth.sign_in_cache_seconds, which also paces how
often last_seen_at is written; forget() drops them at once.
"""

from __future__ import annotations

import logging
import re
import time
import unicodedata
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from inkluse_vault.auth.tokens import AuthError
from inkluse_vault.config import AuthConfig
from inkluse_vault.db import Database
from inkluse_vault.models import SignIn

logger = logging.getLogger(__name__)

SignInKind = Literal["native", "browser", "machine"]

# The header a native app names itself with: UTF-8, at most this many characters.
# Longer names are cut, not refused.
DEVICE_NAME_HEADER = b"x-device-name"
MAX_DEVICE_NAME_LENGTH = 64


class DeviceRevoked(AuthError):
    """The sign-in this token belongs to has been revoked."""

    status = 401
    detail = "device_revoked"


class DeviceUnrecognised(AuthError):
    """A native app's token that names no sign-in this vault can list."""

    status = 401
    detail = "device_unrecognised"


@dataclass(frozen=True)
class Presented:
    """
    The sign-in a token presents.

    Attributes:
        kind: native, browser or machine
        handle: What identifies it among sign-ins of its kind
        authenticated_at: When the person last proved who they are (a browser's
            auth_time), else when the token was issued
    """

    kind: SignInKind
    handle: str
    authenticated_at: datetime


def _instant(value: Any) -> datetime | None:
    """A numeric claim as an aware datetime, or None."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return datetime.fromtimestamp(float(value), tz=UTC)


class Identifier:
    """Tells the kind and handle of a validated token (see the module docstring)."""

    def __init__(self, config: AuthConfig) -> None:
        self._native_client = config.native_client_id
        self._claim = config.native_handle_claim
        pattern = config.native_handle_pattern
        self._pattern = re.compile(pattern) if pattern else None

    def identify(self, claims: Mapping[str, Any]) -> Presented:
        """
        The sign-in a validated token belongs to.

        Raises:
            DeviceUnrecognised: A native app's token without a usable handle
        """
        subject = str(claims["sub"])
        issued_at = _instant(claims.get("iat")) or datetime.now(UTC)
        client = claims.get("azp") or claims.get("client_id")
        if self._native_client and client == self._native_client:
            value = claims.get(self._claim)
            handle = value if isinstance(value, str) else None
            if handle and self._pattern:
                match = self._pattern.fullmatch(handle)
                handle = match.group(1) if match else None
            if not handle:
                logger.error(
                    "Refused a native token whose %s claim names no sign-in "
                    "(auth.native_handle_claim, auth.native_handle_pattern)",
                    self._claim,
                )
                raise DeviceUnrecognised()
            return Presented("native", handle, issued_at)
        if "auth_time" in claims or "sid" in claims:
            return Presented("browser", subject, _instant(claims.get("auth_time")) or issued_at)
        return Presented("machine", subject, issued_at)


def device_name(raw: bytes | None) -> str | None:
    """The name an X-Device-Name header carries: UTF-8, control characters dropped, cut
    to MAX_DEVICE_NAME_LENGTH. None when there is none."""
    if not raw:
        return None
    text = raw.decode("utf-8", errors="replace")
    text = "".join(ch for ch in text if unicodedata.category(ch)[0] != "C").strip()
    return text[:MAX_DEVICE_NAME_LENGTH] or None


def refuses(presented: Presented, revoked_at: datetime | None) -> bool:
    """Whether a sign-in revoked at `revoked_at` refuses this token."""
    if revoked_at is None:
        return False
    if presented.kind == "browser":
        return presented.authenticated_at <= revoked_at
    return True


@dataclass(frozen=True)
class Recorded:
    """What the store knows about a sign-in after recording a use of it."""

    sign_in_id: uuid.UUID
    subject: str
    name: str | None
    revoked_at: datetime | None


class SignInRegistry:
    """Matches each request to its sign-in and refuses a revoked one."""

    def __init__(self, db: Database, config: AuthConfig) -> None:
        self._db = db
        self._identifier = Identifier(config)
        self._cache_seconds = config.sign_in_cache_seconds
        self._cache: dict[tuple[str, str], tuple[float, Recorded]] = {}

    async def admit(self, claims: Mapping[str, Any], name: str | None) -> uuid.UUID:
        """
        The id of the sign-in a validated token belongs to.

        Raises:
            DeviceRevoked: That sign-in has been revoked
            DeviceUnrecognised: A native token without a usable handle
        """
        presented = self._identifier.identify(claims)
        subject = str(claims["sub"])
        key = (presented.kind, presented.handle)
        cached = self._cache.get(key)
        recorded: Recorded | None = None
        if cached is not None and cached[0] > time.monotonic():
            recorded = cached[1]
            # Anything the row does not already say is written through: a sign-in now
            # someone else's, a new name, or a browser entry a fresh sign-in reinstates.
            if (
                recorded.subject != subject
                or (name is not None and name != recorded.name)
                or (recorded.revoked_at is not None and not refuses(presented, recorded.revoked_at))
            ):
                recorded = None
        if recorded is None:
            recorded = await self._record(presented, subject, name)
            self._cache[key] = (time.monotonic() + self._cache_seconds, recorded)
        if refuses(presented, recorded.revoked_at):
            raise DeviceRevoked()
        return recorded.sign_in_id

    def forget(self) -> None:
        """Drop everything remembered, so a revocation counts at once."""
        self._cache.clear()

    async def _record(self, presented: Presented, subject: str, name: str | None) -> Recorded:
        """Create the sign-in on first sight; otherwise, unless it refuses this token, mark
        it seen now, as `subject`'s, under `name` (when one is given). A browser entry a
        fresh sign-in got past is reinstated."""
        async with self._db.transaction() as session:
            inserted = await session.scalar(
                pg_insert(SignIn)
                .values(
                    id=uuid.uuid4(),
                    kind=presented.kind,
                    handle=presented.handle,
                    subject=subject,
                    device_name=name,
                )
                .on_conflict_do_nothing(index_elements=[SignIn.kind, SignIn.handle])
                .returning(SignIn.id)
            )
            if inserted is not None:
                return Recorded(inserted, subject, name, None)
            row = (
                await session.execute(
                    select(SignIn.id, SignIn.device_name, SignIn.revoked_at).where(
                        SignIn.kind == presented.kind, SignIn.handle == presented.handle
                    )
                )
            ).one()
            if refuses(presented, row.revoked_at):
                return Recorded(row.id, subject, row.device_name, row.revoked_at)
            kept_name = name if name is not None else row.device_name
            await session.execute(
                update(SignIn)
                .where(SignIn.id == row.id)
                .values(
                    subject=subject, device_name=kept_name, last_seen_at=func.now(), revoked_at=None
                )
            )
        return Recorded(row.id, subject, kept_name, None)
