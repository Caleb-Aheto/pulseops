"""Probe input and output value objects (ARCHITECTURE §7).

``error_type`` values are persisted in ``probe_runs.error_type``: never rename one.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Final

from pulseops.domain.enums import HttpMethod, ProbeOutcome

MAX_ERROR_MESSAGE_LENGTH: Final = 1024

# `error_type` values, one per row of the ARCHITECTURE §7.2 table.
STATUS_MISMATCH: Final = "status_mismatch"
KEYWORD_MISSING: Final = "keyword_missing"
TOO_MANY_REDIRECTS: Final = "too_many_redirects"
CONNECT_TIMEOUT: Final = "connect_timeout"
READ_TIMEOUT: Final = "read_timeout"
WRITE_TIMEOUT: Final = "write_timeout"
POOL_TIMEOUT: Final = "pool_timeout"
DEADLINE_EXCEEDED: Final = "deadline_exceeded"
TLS_ERROR: Final = "tls_error"
CONNECT_ERROR: Final = "connect_error"
PROTOCOL_ERROR: Final = "protocol_error"
TRANSPORT_ERROR: Final = "transport_error"
INVALID_URL: Final = "invalid_url"
INTERNAL: Final = "internal"


@dataclass(frozen=True, slots=True)
class ProbeSpec:
    """What to probe and how: the probe-relevant part of a monitor's configuration."""

    url: str
    method: HttpMethod = HttpMethod.GET
    expected_status_codes: frozenset[int] = frozenset({200})
    keyword: str | None = None
    timeout_seconds: float = 10.0
    interval_seconds: int = 60
    follow_redirects: bool = True
    verify_tls: bool = True

    def __post_init__(self) -> None:
        """Reject a spec the prober cannot run as ARCHITECTURE §7.1 describes."""
        if not self.expected_status_codes:
            msg = "expected_status_codes must not be empty"
            raise ValueError(msg)
        if self.timeout_seconds <= 0:
            msg = "timeout_seconds must be positive"
            raise ValueError(msg)
        if self.keyword is not None and self.method is not HttpMethod.GET:
            msg = "keyword requires method GET"
            raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class ProbeResult:
    """The classified outcome of one probe, including its retries (ARCHITECTURE §7.2)."""

    outcome: ProbeOutcome
    status_code: int | None
    error_type: str | None
    error_message: str | None
    duration_ms: int  # duration of the FINAL attempt
    response_bytes: int | None
    attempts: int
    started_at: datetime
    finished_at: datetime
