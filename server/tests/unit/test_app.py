"""The skeleton loads its configuration and answers its health route."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from inkluse_vault.app import create_app
from inkluse_vault.config import ConfigError, VaultConfig, load_config

REQUIRED_ENV = {
    "INKLUSE_VAULT_AUTH_ISSUER": "https://issuer.example.com",
    "INKLUSE_VAULT_AUTH_JWKS_URL": "https://issuer.example.com/keys",
    "INKLUSE_VAULT_AUTH_AUDIENCES": "inkluse",
    "INKLUSE_VAULT_DATABASE_URL": "postgresql+asyncpg://vault@127.0.0.1:1/vault",
    "INKLUSE_VAULT_VAULT_BASE_URL": "https://vault.example.com",
}


@pytest.fixture
def config(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> VaultConfig:
    """A configuration from the committed defaults plus the required values."""
    for name, value in REQUIRED_ENV.items():
        monkeypatch.setenv(name, value)
    return load_config(override_path=tmp_path / "absent.yaml")


def test_defaults_plus_required_values_load(config: VaultConfig) -> None:
    """The committed defaults are complete once the required values are given."""
    assert config.auth.audiences == ["inkluse"]


def test_libpq_database_url_gets_the_async_driver(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A plain postgresql:// URL, as database operators hand it out, still connects."""
    for name, value in REQUIRED_ENV.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("INKLUSE_VAULT_DATABASE_URL", "postgresql://app:pw@db-rw.vault:5432/app")
    config = load_config(override_path=tmp_path / "absent.yaml")
    assert config.database.url == "postgresql+asyncpg://app:pw@db-rw.vault:5432/app"


def test_missing_issuer_refuses_to_start(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """An empty issuer is a startup error, never "auth off"."""
    for name, value in REQUIRED_ENV.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("INKLUSE_VAULT_AUTH_ISSUER")
    with pytest.raises(ConfigError):
        load_config(override_path=tmp_path / "absent.yaml")


def test_missing_base_url_refuses_to_start(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Claims and purges are compared with the base URL, so it has no default."""
    for name, value in REQUIRED_ENV.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("INKLUSE_VAULT_VAULT_BASE_URL")
    with pytest.raises(ConfigError):
        load_config(override_path=tmp_path / "absent.yaml")


def test_health_needs_no_token_and_reports_the_database(config: VaultConfig) -> None:
    """The health route answers without a token, and not ok while the database is down."""
    response = TestClient(create_app(config, sweeper=False)).get("/api/health")
    assert response.status_code == 503
    assert response.json()["error"] == "database_unavailable"


def test_every_other_api_route_needs_a_token(config: VaultConfig) -> None:
    """No route under /api answers without a bearer token, unknown paths included."""
    client = TestClient(create_app(config, sweeper=False))
    for path in ("/api/v1/tenants", "/api/v1/admin/tenants", "/api/v1/nothing", "/api"):
        response = client.get(path)
        assert response.status_code == 401, path
        assert response.headers["www-authenticate"] == "Bearer"


def test_auth_config_says_how_long_a_sign_in_lasts_only_when_configured(
    config: VaultConfig,
) -> None:
    """The field is served when the operator states it, and absent otherwise."""
    absent = TestClient(create_app(config, sweeper=False)).get("/api/auth/config")
    assert absent.status_code == 200 and "sign_in_days" not in absent.json()
    stated = config.model_copy(update={"auth": config.auth.model_copy(update={"sign_in_days": 30})})
    served = TestClient(create_app(stated, sweeper=False)).get("/api/auth/config")
    assert served.json()["sign_in_days"] == 30


def test_a_base_url_no_client_can_name_is_refused_at_start(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    Clients drop a trailing slash from the address before they sign a claim for it, and the
    vault compares the claim's address with its base URL exactly.
    """
    for name, value in REQUIRED_ENV.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("INKLUSE_VAULT_VAULT_BASE_URL", "https://vault.example.com/")
    with pytest.raises(ConfigError):
        load_config(override_path=tmp_path / "absent.yaml")


def test_a_variable_that_names_no_setting_is_refused_at_start(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """
    A mistyped name (no S in OPERATOR_SUBJECTS) stops the start instead of leaving the vault
    without an operator; a variable an override's placeholder names is not mistyped.
    """
    for name, value in REQUIRED_ENV.items():
        monkeypatch.setenv(name, value)
    override = tmp_path / "override.yaml"
    override.write_text("auth:\n  native_client_id: ${INKLUSE_VAULT_CLIENT}\n")
    monkeypatch.setenv("INKLUSE_VAULT_CLIENT", "native")
    assert load_config(override_path=override).auth.native_client_id == "native"
    monkeypatch.setenv("INKLUSE_VAULT_AUTH_OPERATOR_SUBJECT", "someone")
    with pytest.raises(ConfigError, match="INKLUSE_VAULT_AUTH_OPERATOR_SUBJECT"):
        load_config(override_path=override)


def test_the_default_scopes_ask_for_a_sign_in_that_outlives_its_access_token(
    config: VaultConfig,
) -> None:
    """Without `offline_access` most providers issue no refresh token, and the nightly runs
    end as signed out when the first access token does."""
    scopes = TestClient(create_app(config, sweeper=False)).get("/api/auth/config").json()["scopes"]
    assert "offline_access" in scopes.split()
