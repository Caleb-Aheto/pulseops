"""Process settings loaded from ``PULSEOPS_*`` variables and ``.env`` (ARCHITECTURE §13).

Precedence, highest first: init arguments, environment variables, ``.env``, field defaults.
"""

import functools
from typing import Annotated, Final, Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url

from pulseops.core.errors import ConfigurationError

type Environment = Literal["dev", "test", "prod"]
type LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]

# Accepted URL schemes and the async driver each one is normalised to (ARCHITECTURE §6.5).
_ASYNC_SCHEMES: dict[str, str] = {
    "postgresql": "postgresql+asyncpg",
    "postgresql+asyncpg": "postgresql+asyncpg",
    "sqlite": "sqlite+aiosqlite",
    "sqlite+aiosqlite": "sqlite+aiosqlite",
}

# Schemes accepted for PULSEOPS_ALERT_WEBHOOK_URL (ARCHITECTURE §8.6).
_WEBHOOK_SCHEMES: Final = frozenset({"http", "https"})


def normalize_database_url(url: str) -> str:
    """Rewrite a sync ``postgresql``/``sqlite`` URL to its async driver; reject other schemes."""
    scheme, separator, rest = url.strip().partition("://")
    target = _ASYNC_SCHEMES.get(scheme.lower()) if separator else None
    if target is None:
        # Never echo the URL itself: it may carry a password.
        shown = scheme.lower() if separator else "<missing>"
        raise ConfigurationError(
            f"Unsupported database URL scheme {shown!r}: use postgresql:// or sqlite:///."
        )
    return f"{target}://{rest}"


def validate_webhook_url(url: str) -> str:
    """Return ``url`` stripped; ``""`` (disabled) or an absolute http(s) URL with a host.

    The error never contains the URL: chat webhook URLs carry their secret in the path.
    """
    url = url.strip()
    if not url:
        return ""
    if any(char.isspace() or not char.isprintable() for char in url):
        msg = "must not contain whitespace or control characters"
        raise ValueError(msg)
    try:
        parts = urlsplit(url)
        hostname = parts.hostname
        has_userinfo = parts.username is not None or parts.password is not None
        _ = parts.port  # raises ValueError for a non-numeric or out-of-range port
    except ValueError:
        msg = "is not a valid URL"
        raise ValueError(msg) from None
    if parts.scheme.lower() not in _WEBHOOK_SCHEMES:
        msg = "must use the http or https scheme"
        raise ValueError(msg)
    if not hostname:
        msg = "must include a host"
        raise ValueError(msg)
    if has_userinfo:
        msg = "must not contain user info (put credentials in the path or query instead)"
        raise ValueError(msg)
    return url


class Settings(BaseSettings):
    """Every ``PULSEOPS_*`` setting with its default and constraints (ARCHITECTURE §13)."""

    model_config = SettingsConfigDict(
        env_prefix="PULSEOPS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    env: Environment = "dev"
    database_url: str = "sqlite+aiosqlite:///./pulseops.db"
    db_echo: bool = False
    log_level: LogLevel = "INFO"
    # Defaults to `env == "prod"` when unset (see `_default_log_json`).
    log_json: bool = False
    api_host: str = "127.0.0.1"
    api_port: Annotated[int, Field(ge=1, le=65535)] = 8000
    api_token: SecretStr | None = None
    embedded_worker: bool = False
    max_concurrent_probes: Annotated[int, Field(ge=1, le=500)] = 20
    probe_retries: Annotated[int, Field(ge=0, le=3)] = 1
    probe_retry_backoff_seconds: Annotated[float, Field(ge=0)] = 0.5
    probe_max_body_bytes: Annotated[int, Field(gt=0)] = 1_048_576
    reconcile_interval_seconds: Annotated[int, Field(ge=5, le=300)] = 15
    manual_probe_cooldown_seconds: Annotated[int, Field(ge=0, le=3600)] = 30
    retention_days: Annotated[int, Field(ge=1, le=3650)] = 30
    # Separate from `retention_days`: a report holds its whole analysis, so it is far larger.
    audit_retention_days: Annotated[int, Field(ge=1, le=3650)] = 30
    audit_max_upload_bytes: Annotated[int, Field(gt=0)] = 52_428_800
    audit_max_reject_ratio: Annotated[float, Field(ge=0, le=1)] = 0.2
    audit_top_n: Annotated[int, Field(ge=1, le=100)] = 10
    # Comma-separated `path:format` or `path:format:monitor_name` entries tailed by the worker;
    # parsed by `pulseops.services.log_watch.parse_watch_paths` (ARCHITECTURE §12.5).
    watch_paths: str = ""
    watch_interval_seconds: Annotated[int, Field(ge=1, le=3600)] = 5
    # Where incident and live-audit alerts are POSTed; empty disables alerts (§8.6). A secret:
    # chat webhook URLs carry their token in the path.
    alert_webhook_url: SecretStr = SecretStr("")
    # Serve the anonymous status page and its data (`/status`, `/api/v1/public/status`; §10.3).
    # `false` turns both into `404 status_page_not_found`.
    public_status_enabled: bool = True

    @model_validator(mode="before")
    @classmethod
    def _default_log_json(cls, data: object) -> object:
        # `data` is the merged init/env/.env input, keyed by field name.
        if isinstance(data, dict) and data.get("log_json") is None:
            return {**data, "log_json": data.get("env") == "prod"}
        return data

    @field_validator("database_url", mode="after")
    @classmethod
    def _normalize_database_url(cls, value: str) -> str:
        return normalize_database_url(value)

    @field_validator("log_level", mode="before")
    @classmethod
    def _upper_log_level(cls, value: object) -> object:
        return value.strip().upper() if isinstance(value, str) else value

    @field_validator("api_token", mode="before")
    @classmethod
    def _blank_token_is_none(cls, value: object) -> object:
        # `PULSEOPS_API_TOKEN=` must disable auth, never enable an empty bearer token.
        if isinstance(value, str) and not value.strip():
            return None
        return value

    @field_validator("alert_webhook_url", mode="after")
    @classmethod
    def _validate_alert_webhook_url(cls, value: SecretStr) -> SecretStr:
        return SecretStr(validate_webhook_url(value.get_secret_value()))

    def masked_database_url(self) -> str:
        """Return the database URL with any password replaced by ``***`` (safe to log)."""
        return make_url(self.database_url).render_as_string(hide_password=True)


@functools.lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Load the process settings once; invalid values raise ``ConfigurationError``."""
    try:
        return Settings()
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(part) for part in error['loc'])}: {error['msg']}"
            for error in exc.errors(include_input=False, include_url=False)
        )
        # `from None`: the chained ValidationError would print the raw (possibly secret) input.
        raise ConfigurationError(f"Invalid settings: {problems}") from None
