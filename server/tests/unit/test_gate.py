"""A sign-in over its request rate: the 429 and what it tells the client to do."""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from inkluse_vault.auth.gate import AuthGate, RateLimiter
from inkluse_vault.config import VaultConfig, load_config
from tests.unit.test_app import REQUIRED_ENV

SIGN_IN = uuid.uuid4()


@pytest.fixture
def config(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> VaultConfig:
    """A configuration from the committed defaults plus the required values."""
    for name, value in REQUIRED_ENV.items():
        monkeypatch.setenv(name, value)
    return load_config(override_path=tmp_path / "absent.yaml")


class Verifier:
    """Accepts any token as one subject."""

    async def verify(self, token: str) -> Mapping[str, Any]:
        """The claims of a token that is always valid."""
        return {"sub": "someone", "iss": "https://issuer.example.com"}


class SignIns:
    """Every request belongs to the same sign-in."""

    async def admit(self, claims: Mapping[str, Any], name: str | None) -> uuid.UUID:
        """The one sign-in."""
        return SIGN_IN


def client(config: VaultConfig, per_second: float, burst: float) -> TestClient:
    """The gate in front of an app that answers 200, with a given request rate."""
    limits = config.limits.model_copy(
        update={"requests_per_second": per_second, "request_burst": burst}
    )
    app = FastAPI()

    @app.get("/api/v1/anything")
    async def anything() -> dict[str, str]:
        return {"status": "ok"}

    gated = AuthGate(
        app,
        config.model_copy(update={"limits": limits}),
        Verifier(),  # type: ignore[arg-type]
        SignIns(),  # type: ignore[arg-type]
    )
    return TestClient(gated)


def test_a_request_over_the_rate_is_told_how_long_to_wait(config: VaultConfig) -> None:
    """429 carries Retry-After in whole seconds, never zero; waiting that long is enough."""
    api = client(config, per_second=0.4, burst=2)
    auth = {"Authorization": "Bearer t"}
    assert [api.get("/api/v1/anything", headers=auth).status_code for _ in range(2)] == [200, 200]
    refused = api.get("/api/v1/anything", headers=auth)
    assert refused.status_code == 429 and refused.json()["error"] == "rate_limited"
    # One request needs 1 / 0.4 = 2.5 seconds of refill, so the header says 3.
    assert refused.headers["retry-after"] == "3"


def test_the_wait_is_the_time_until_one_request_is_allowed() -> None:
    """The limiter answers 0 while allowed, then the seconds until it holds a request again."""
    limiter = RateLimiter(per_second=2.0, burst=1.0, tracked=10)
    key = uuid.uuid4()
    assert limiter.take(key) == 0.0
    wait = limiter.take(key)
    assert 0.4 < wait <= 0.5
    # A refused request spends nothing: asking again does not push the wait out.
    assert limiter.take(key) <= wait
