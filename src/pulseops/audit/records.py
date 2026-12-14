"""Parsed log records and parse rejections (ARCHITECTURE §12.1, §12.2)."""

from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit


@dataclass(frozen=True, slots=True)
class LogRecord:
    """One parsed request: a UTC timestamp, a status code and the optional fields of §12.2."""

    ts: datetime
    status: int
    method: str | None = None
    path: str | None = None
    latency_ms: float | None = None
    client: str | None = None
    bytes_sent: int | None = None

    def __post_init__(self) -> None:
        if self.ts.tzinfo is None or self.ts.utcoffset() != UTC.utcoffset(None):
            msg = f"LogRecord.ts must be timezone-aware UTC, got {self.ts!r}"
            raise ValueError(msg)


@dataclass(frozen=True, slots=True)
class ParseRejected:
    """A line that does not match its format; ``reason`` never contains the raw line."""

    reason: str


type ParseResult = LogRecord | ParseRejected

MIN_STATUS = 100
MAX_STATUS = 599
LATENCY_DECIMALS = 3


def to_utc(value: datetime) -> datetime:
    """Return ``value`` in UTC; a naive datetime is taken to already be UTC (§12.2)."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def strip_query(target: str) -> str:
    """Return the path of a request target or URL, without its query string or fragment."""
    return urlsplit(target).path or "/"


def seconds_to_ms(seconds: float) -> float:
    """Convert a duration in seconds to milliseconds, rounded to 3 dp."""
    return round(seconds * 1000, LATENCY_DECIMALS)


def is_valid_status(status: int) -> bool:
    """Whether ``status`` is a plausible HTTP status code (100 to 599)."""
    return MIN_STATUS <= status <= MAX_STATUS
