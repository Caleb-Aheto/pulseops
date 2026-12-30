"""Monitor request and response models with every constraint of ARCHITECTURE §10.1."""

import uuid
from datetime import datetime
from typing import Annotated, Self
from urllib.parse import urlsplit

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

from pulseops.domain.enums import HttpMethod, MonitorStatus, TlsAlertLevel
from pulseops.schemas.probes import ProbeRunRead, UptimeRead

NAME_PATTERN = r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$"
MAX_URL_LENGTH = 2048
ALLOWED_URL_SCHEMES = frozenset({"http", "https"})


def _check_url(value: str) -> str:
    """Accept only absolute ``http``/``https`` URLs with a host and no userinfo (§10.1)."""
    if any(character.isspace() for character in value):
        msg = "url must not contain whitespace"
        raise ValueError(msg)
    parts = urlsplit(value)
    if parts.scheme.lower() not in ALLOWED_URL_SCHEMES:
        msg = "url scheme must be http or https"
        raise ValueError(msg)
    if "@" in parts.netloc:
        msg = "url must not contain userinfo (credentials)"
        raise ValueError(msg)
    if not parts.hostname:
        msg = "url must include a host"
        raise ValueError(msg)
    return value


def _check_unique(codes: list[int]) -> list[int]:
    """Reject repeated status codes."""
    if len(set(codes)) != len(codes):
        msg = "expected_status_codes must not contain duplicates"
        raise ValueError(msg)
    return codes


type MonitorName = Annotated[str, Field(max_length=64, pattern=NAME_PATTERN)]
type MonitorUrl = Annotated[str, Field(max_length=MAX_URL_LENGTH), AfterValidator(_check_url)]
type StatusCode = Annotated[int, Field(ge=100, le=599)]
type StatusCodes = Annotated[
    list[StatusCode], Field(min_length=1, max_length=20), AfterValidator(_check_unique)
]
type Keyword = Annotated[str, Field(min_length=1, max_length=256)]
type IntervalSeconds = Annotated[int, Field(ge=10, le=86400)]
type TimeoutSeconds = Annotated[float, Field(gt=0, le=60)]
type Threshold = Annotated[int, Field(ge=1, le=10)]
type CooldownSeconds = Annotated[int, Field(ge=0, le=86400)]


def cross_field_errors(
    *,
    method: HttpMethod,
    keyword: str | None,
    interval_seconds: int,
    timeout_seconds: float,
) -> list[str]:
    """Return the cross-field rule violations of a monitor configuration (§10.1, I4)."""
    errors: list[str] = []
    if timeout_seconds >= interval_seconds:
        errors.append("timeout_seconds must be lower than interval_seconds")
    if keyword is not None and method is not HttpMethod.GET:
        errors.append("keyword requires method GET")
    return errors


class MonitorCreate(BaseModel):
    """Request body that creates a monitor."""

    model_config = ConfigDict(extra="forbid")

    name: MonitorName
    url: MonitorUrl
    method: HttpMethod = HttpMethod.GET
    expected_status_codes: StatusCodes = Field(default_factory=lambda: [200])
    keyword: Keyword | None = None
    interval_seconds: IntervalSeconds = 60
    timeout_seconds: TimeoutSeconds = 10.0
    follow_redirects: bool = True
    verify_tls: bool = True
    failure_threshold: Threshold = 3
    recovery_threshold: Threshold = 2
    reopen_cooldown_seconds: CooldownSeconds = 300
    enabled: bool = True

    @model_validator(mode="after")
    def _check_cross_field_rules(self) -> Self:  # noqa: N804 - "after" mode gets the instance
        errors = cross_field_errors(
            method=self.method,
            keyword=self.keyword,
            interval_seconds=self.interval_seconds,
            timeout_seconds=self.timeout_seconds,
        )
        if errors:
            raise ValueError("; ".join(errors))
        return self


# `keyword` is the only configuration column that may be cleared with an explicit null.
_NULLABLE_UPDATE_FIELDS = frozenset({"keyword"})


class MonitorUpdate(BaseModel):
    """Partial configuration update. Cross-field rules are re-checked by the service (§10.1)."""

    model_config = ConfigDict(extra="forbid")

    name: MonitorName | None = None
    url: MonitorUrl | None = None
    method: HttpMethod | None = None
    expected_status_codes: StatusCodes | None = None
    keyword: Keyword | None = None
    interval_seconds: IntervalSeconds | None = None
    timeout_seconds: TimeoutSeconds | None = None
    follow_redirects: bool | None = None
    verify_tls: bool | None = None
    failure_threshold: Threshold | None = None
    recovery_threshold: Threshold | None = None
    reopen_cooldown_seconds: CooldownSeconds | None = None
    enabled: bool | None = None

    @model_validator(mode="after")
    def _reject_explicit_nulls(self) -> Self:  # noqa: N804 - "after" mode gets the instance
        nulls = sorted(
            field
            for field in self.model_fields_set - _NULLABLE_UPDATE_FIELDS
            if getattr(self, field) is None
        )
        if nulls:
            msg = f"{', '.join(nulls)} may not be null"
            raise ValueError(msg)
        return self

    def changes(self) -> dict[str, object]:
        """Return only the fields the caller set, ready to apply to the monitor."""
        return self.model_dump(exclude_unset=True)


class MonitorRead(BaseModel):
    """A monitor's configuration and runtime state."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    url: str
    method: HttpMethod
    expected_status_codes: list[int]
    keyword: str | None
    interval_seconds: int
    timeout_seconds: float
    follow_redirects: bool
    verify_tls: bool
    failure_threshold: int
    recovery_threshold: int
    reopen_cooldown_seconds: int
    enabled: bool
    status: MonitorStatus
    consecutive_failures: int
    consecutive_successes: int
    last_probe_at: datetime | None
    last_status_change_at: datetime | None
    # The leaf TLS certificate of an https target, from the latest scheduled probe (§7.3).
    tls_expires_at: datetime | None
    tls_alert_level: TlsAlertLevel
    created_at: datetime
    updated_at: datetime
    # Computed, not stored: the scheduled check is late (§8.7). ``MonitorService`` sets it.
    overdue: bool = False


class MonitorDetail(MonitorRead):
    """``monitor show``: the monitor plus its latest probe runs and 24 h telemetry (§11)."""

    latest_probe_runs: list[ProbeRunRead]
    uptime: UptimeRead
