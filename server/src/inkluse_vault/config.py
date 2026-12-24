"""
Startup configuration of the vault.

Loading order, highest priority last:
    1. config/vault.yaml (complete defaults, always present)
    2. config-custom/vault.override.yaml (sparse override, optional)
    3. INKLUSE_VAULT_<SECTION>_<KEY> environment variables
    4. ${VAR} placeholders resolved from the environment

The result is validated by pydantic models without defaults of their own, so a
value missing from the files stops the vault at startup. So does a variable with the
INKLUSE_VAULT_ prefix that names neither a setting nor a placeholder: a mistyped name
would otherwise leave its setting at the default without a word.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, PositiveInt, ValidationError, field_validator

ENV_PREFIX = "INKLUSE_VAULT"
REPO_ROOT = Path(__file__).resolve().parents[3]
_PLACEHOLDER_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


class ConfigError(Exception):
    """Raised when configuration is missing, invalid or unresolvable."""


class ServerConfig(BaseModel):
    """HTTP server."""

    host: str
    port: int
    log_level: str


class VaultSection(BaseModel):
    """This vault's identity; see `vault:` in config/vault.yaml."""

    base_url: str

    @field_validator("base_url")
    @classmethod
    def _must_be_set(cls, value: str) -> str:
        """
        Refuse an empty base URL, and one ending in a slash: claims and purges are compared
        with it exactly, and clients drop a trailing slash from the address they sign for.
        """
        if not value:
            raise ValueError(f"must be set ({ENV_PREFIX}_VAULT_BASE_URL)")
        if value.endswith("/"):
            raise ValueError(f"must not end in a slash: {value.rstrip('/')}")
        return value


class AuthConfig(BaseModel):
    """Token validation; see `auth:` in config/vault.yaml."""

    issuer: str
    jwks_url: str
    audiences: list[str]
    operator_subjects: list[str]
    operator_reader_subjects: list[str]
    operator_quota_bytes: int
    leeway_seconds: float
    max_token_lifetime_seconds: float
    jwks_cache_seconds: float
    request_timeout_seconds: float
    token_cache_seconds: float
    sign_in_cache_seconds: float
    native_client_id: str
    native_scopes: str
    sign_in_days: PositiveInt | None
    native_handle_claim: str
    native_handle_pattern: str

    @property
    def operators(self) -> frozenset[str]:
        """The operator subjects, without empty entries."""
        return frozenset(self.operator_subjects) - {""}

    @property
    def operator_readers(self) -> frozenset[str]:
        """The subjects that read operators' tenants, without empty entries."""
        return frozenset(self.operator_reader_subjects) - {""}

    @field_validator("native_handle_pattern")
    @classmethod
    def _must_compile(cls, value: str) -> str:
        """Refuse a pattern that is not a regular expression with a group."""
        if value and re.compile(value).groups < 1:
            raise ValueError("must contain a group")
        return value

    @field_validator("issuer", "jwks_url")
    @classmethod
    def _must_be_set(cls, value: str) -> str:
        """Refuse an empty issuer or key set URL rather than running without one."""
        if not value:
            raise ValueError("must be set (see auth: in config/vault.yaml)")
        return value

    @field_validator("audiences")
    @classmethod
    def _must_not_be_empty(cls, value: list[str]) -> list[str]:
        """Refuse an empty audience list; it has no safe default."""
        if not value:
            raise ValueError("must name at least one audience (see auth: in config/vault.yaml)")
        return value


class DatabaseConfig(BaseModel):
    """Postgres connection."""

    url: str
    pool_size: int

    @field_validator("url")
    @classmethod
    def _must_be_set(cls, value: str) -> str:
        """Refuse an empty database URL; give a libpq-style URL the asyncpg driver."""
        if not value:
            raise ValueError(f"must be set ({ENV_PREFIX}_DATABASE_URL)")
        for scheme in ("postgresql://", "postgres://"):
            if value.startswith(scheme):
                return "postgresql+asyncpg://" + value.removeprefix(scheme)
        return value


class BlobsConfig(BaseModel):
    """Blob storage on a filesystem volume."""

    path: Path
    incomplete_retention_days: int
    sweep_interval_seconds: float


class LimitsConfig(BaseModel):
    """Request and page limits."""

    max_batch_bytes: int
    max_statement_bytes: int
    max_import_bytes: int
    default_page_size: int
    max_page_size: int
    clock_skew_seconds: float
    requests_per_second: float
    request_burst: float
    rate_limit_tracked_sign_ins: int


class VaultConfig(BaseModel):
    """Everything the vault reads at startup."""

    server: ServerConfig
    vault: VaultSection
    auth: AuthConfig
    database: DatabaseConfig
    blobs: BlobsConfig
    limits: LimitsConfig


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> None:
    """
    Merge override into base in place; override wins.

    Args:
        base: Dict to merge into
        override: Dict whose values take precedence
    """
    for key, value in override.items():
        if isinstance(base.get(key), dict) and isinstance(value, dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value


def _apply_env_overrides(prefix: str, config: dict[str, Any]) -> set[str]:
    """
    Replace values that have a PREFIX_SECTION_KEY environment variable.

    Only keys present in the files are eligible; lists are comma-separated.

    Args:
        prefix: Variable prefix accumulated so far
        config: Dict to update in place

    Returns:
        The name of every eligible variable, set or not
    """
    names: set[str] = set()
    for key, value in config.items():
        name = f"{prefix}_{key}".upper()
        if isinstance(value, dict):
            names |= _apply_env_overrides(name, value)
            continue
        names.add(name)
        raw = os.environ.get(name)
        if raw is None:
            continue
        if isinstance(value, list):
            config[key] = [item.strip() for item in raw.split(",") if item.strip()]
        else:
            config[key] = raw
    return names


def _placeholders(value: Any) -> set[str]:
    """
    The name of every ${VAR} placeholder in a config value.

    Args:
        value: Any config value
    """
    if isinstance(value, dict):
        return set().union(*map(_placeholders, value.values()))
    if isinstance(value, list):
        return set().union(*map(_placeholders, value))
    if isinstance(value, str):
        return set(_PLACEHOLDER_RE.findall(value))
    return set()


def _resolve_placeholders(value: Any) -> Any:
    """
    Replace ${VAR} placeholders from the environment; an unset variable becomes "".

    Args:
        value: Any config value

    Returns:
        The value with placeholders substituted
    """
    if isinstance(value, dict):
        return {k: _resolve_placeholders(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_placeholders(v) for v in value]
    if isinstance(value, str):
        return _PLACEHOLDER_RE.sub(lambda m: os.environ.get(m.group(1), ""), value)
    return value


def load_config(
    default_path: Path = REPO_ROOT / "config" / "vault.yaml",
    override_path: Path = REPO_ROOT / "config-custom" / "vault.override.yaml",
) -> VaultConfig:
    """
    Load, merge and validate the configuration.

    Args:
        default_path: The complete default file
        override_path: The sparse override, skipped when absent

    Returns:
        The validated configuration

    Raises:
        ConfigError: If a value is missing or invalid, or a variable with the vault's
            prefix names no setting and no placeholder
    """
    with default_path.open() as f:
        config: dict[str, Any] = yaml.safe_load(f) or {}
    if override_path.exists():
        with override_path.open() as f:
            _deep_merge(config, yaml.safe_load(f) or {})
    known = _apply_env_overrides(ENV_PREFIX, config) | _placeholders(config)
    unknown = sorted(
        name for name in os.environ if name.startswith(f"{ENV_PREFIX}_") and name not in known
    )
    if unknown:
        raise ConfigError(f"no setting is named by {', '.join(unknown)}")
    try:
        return VaultConfig.model_validate(_resolve_placeholders(config))
    except ValidationError as exc:
        raise ConfigError(f"invalid configuration: {exc}") from exc
