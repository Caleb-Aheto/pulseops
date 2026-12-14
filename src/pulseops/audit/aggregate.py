"""Single-pass, bounded-memory aggregation of log records (ARCHITECTURE §12.3).

Memory bounds:

- Distinct keys per counter (paths, error paths, clients, sensitive paths and clients) are
  capped at ``MAX_DISTINCT_KEYS``. Once a counter holds that many keys, new keys fold into
  ``OTHER_KEY``, so a counter never holds more than ``MAX_DISTINCT_KEYS + 1`` keys.
- Latency percentiles are exact up to ``MAX_EXACT_LATENCY_SAMPLES`` samples. After that, a
  reservoir sample (Algorithm R) with the fixed ``RESERVOIR_SEED`` keeps them deterministic.
  ``max`` is always exact.
- Per-minute buckets span at most ``MAX_MINUTE_BUCKETS`` minutes (7 days); a record that
  widens the span past that raises ``DomainValidationError``.
"""

import random
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Any, Final

from pulseops.audit.records import LogRecord
from pulseops.core.errors import DomainValidationError
from pulseops.domain.stats import percentile

MAX_DISTINCT_KEYS: Final = 10_000
OTHER_KEY: Final = "__other__"
MAX_EXACT_LATENCY_SAMPLES: Final = 50_000
RESERVOIR_SEED: Final = 0x5EED
MAX_MINUTE_BUCKETS: Final = 10_080  # 7 days
RATIO_DECIMALS: Final = 4
STATUS_CLASSES: Final = ("1xx", "2xx", "3xx", "4xx", "5xx")
# AUD004: a path matches when it starts with one of these, case-insensitively (§12.4).
SENSITIVE_PATH_PREFIXES: Final = (
    "/.env",
    "/.git/",
    "/wp-admin",
    "/wp-login.php",
    "/phpmyadmin",
    "/.aws/",
    "/etc/passwd",
    "/server-status",
)

_MINUTE = timedelta(minutes=1)


def is_sensitive_path(path: str) -> bool:
    """Whether ``path`` starts with one of ``SENSITIVE_PATH_PREFIXES`` (case-insensitive)."""
    return path.lower().startswith(SENSITIVE_PATH_PREFIXES)


def _seeded_rng() -> random.Random:
    return random.Random(RESERVOIR_SEED)  # noqa: S311 - deterministic sampling, not security


def _bump(counter: dict[str, int], key: str) -> str:
    """Add ``by`` to ``key``, folding a new key into ``OTHER_KEY`` once the cap is reached.

    Return the key actually incremented, so that parallel counters fold the same way.
    """
    if key not in counter and len(counter) >= MAX_DISTINCT_KEYS:
        key = OTHER_KEY
    counter[key] = counter.get(key, 0) + 1
    return key


def top(counter: Mapping[str, int], n: int) -> list[tuple[str, int]]:
    """The ``n`` largest entries, by count descending, then key ascending (deterministic)."""
    return sorted(counter.items(), key=lambda item: (-item[1], item[0]))[:n]


def _ratio(part: int, whole: int) -> float:
    return round(part / whole, RATIO_DECIMALS) if whole else 0.0


@dataclass(frozen=True, slots=True)
class LatencyStats:
    """Nearest-rank latency percentiles and the exact maximum, in milliseconds."""

    p50: float
    p95: float
    p99: float
    max: float


def latency_stats(samples: Sequence[float], maximum: float | None) -> LatencyStats | None:
    """Nearest-rank p50/p95/p99 of ``samples`` plus the exact ``maximum``; ``None`` if empty."""
    p50, p95, p99 = (percentile(samples, p) for p in (50, 95, 99))
    if p50 is None or p95 is None or p99 is None or maximum is None:
        return None
    return LatencyStats(p50=p50, p95=p95, p99=p99, max=maximum)


@dataclass(frozen=True, slots=True)
class MinuteBucket:
    """Requests and 5xx responses within one UTC minute."""

    requests: int
    responses_5xx: int


@dataclass(frozen=True, slots=True)
class AuditSummary:
    """Every aggregate of one audit run; ``to_json`` projects the §12.3 ``summary`` from it."""

    requests: int
    status_codes: Mapping[int, int]
    paths: Mapping[str, int]
    error_paths: Mapping[str, int]
    clients: Mapping[str, int]
    client_4xx: Mapping[str, int]
    sensitive_paths: Mapping[str, int]
    sensitive_clients: Mapping[str, int]
    sensitive_requests: int
    latency: LatencyStats | None
    minutes: Mapping[datetime, MinuteBucket]
    window_start: datetime | None
    window_end: datetime | None

    def count_status_range(self, low: int, high: int) -> int:
        """Responses with ``low <= status <= high``."""
        return sum(count for code, count in self.status_codes.items() if low <= code <= high)

    @property
    def responses_4xx(self) -> int:
        """Responses with a 4xx status."""
        return self.count_status_range(400, 499)

    @property
    def responses_5xx(self) -> int:
        """Responses with a 5xx status."""
        return self.count_status_range(500, 599)

    @property
    def peak_rpm(self) -> int:
        """The most requests seen in any single minute (0 when there were none)."""
        return max((bucket.requests for bucket in self.minutes.values()), default=0)

    def to_json(self, top_n: int) -> dict[str, Any]:
        """The JSON-ready ``summary`` of §12.3, with top-N lists cut to ``top_n``."""
        latency = None
        if self.latency is not None:
            latency = {
                "p50": self.latency.p50,
                "p95": self.latency.p95,
                "p99": self.latency.p99,
                "max": self.latency.max,
            }
        return {
            "requests": self.requests,
            "status_classes": {
                name: self.count_status_range(100 * i, 100 * i + 99)
                for i, name in enumerate(STATUS_CLASSES, start=1)
            },
            "status_codes": {
                str(code): self.status_codes[code] for code in sorted(self.status_codes)
            },
            "error_rate_5xx": _ratio(self.responses_5xx, self.requests),
            "rate_4xx": _ratio(self.responses_4xx, self.requests),
            "top_paths": [{"path": k, "count": v} for k, v in top(self.paths, top_n)],
            "top_error_paths": [{"path": k, "count": v} for k, v in top(self.error_paths, top_n)],
            "top_clients": [{"client": k, "count": v} for k, v in top(self.clients, top_n)],
            "latency_ms": latency,
            "peak_rpm": self.peak_rpm,
            "window_start": self.window_start.isoformat() if self.window_start else None,
            "window_end": self.window_end.isoformat() if self.window_end else None,
        }


@dataclass(slots=True)
class Aggregator:
    """Fold ``LogRecord``s into an ``AuditSummary`` in one pass with bounded memory (§12.3)."""

    _requests: int = 0
    _status_codes: dict[int, int] = field(default_factory=dict)
    _paths: dict[str, int] = field(default_factory=dict)
    _error_paths: dict[str, int] = field(default_factory=dict)
    _clients: dict[str, int] = field(default_factory=dict)
    _client_4xx: dict[str, int] = field(default_factory=dict)
    _sensitive_paths: dict[str, int] = field(default_factory=dict)
    _sensitive_clients: dict[str, int] = field(default_factory=dict)
    _sensitive_requests: int = 0
    _latencies: list[float] = field(default_factory=list)
    _latency_seen: int = 0
    _latency_max: float | None = None
    _rng: random.Random = field(default_factory=_seeded_rng)
    _minutes: dict[datetime, list[int]] = field(default_factory=dict)
    _first_minute: datetime | None = None
    _last_minute: datetime | None = None
    _window_start: datetime | None = None
    _window_end: datetime | None = None

    def add(self, record: LogRecord) -> None:
        """Fold one record in. Raises ``DomainValidationError`` past the 7-day minute span."""
        self._add_minute(record)
        self._requests += 1
        self._status_codes[record.status] = self._status_codes.get(record.status, 0) + 1
        is_4xx = 400 <= record.status <= 499
        if record.path is not None:
            _bump(self._paths, record.path)
            if record.status >= 500:
                _bump(self._error_paths, record.path)
        if record.client is not None:
            key = _bump(self._clients, record.client)
            if is_4xx:
                self._client_4xx[key] = self._client_4xx.get(key, 0) + 1
        if record.path is not None and is_sensitive_path(record.path):
            self._sensitive_requests += 1
            _bump(self._sensitive_paths, record.path)
            if record.client is not None:
                _bump(self._sensitive_clients, record.client)
        if record.latency_ms is not None:
            self._add_latency(record.latency_ms)

    def _add_minute(self, record: LogRecord) -> None:
        minute = record.ts.replace(second=0, microsecond=0)
        first = minute if self._first_minute is None else min(self._first_minute, minute)
        last = minute if self._last_minute is None else max(self._last_minute, minute)
        if (last - first) // _MINUTE + 1 > MAX_MINUTE_BUCKETS:
            msg = (
                f"the log spans more than {MAX_MINUTE_BUCKETS} minutes (7 days); "
                "split it into smaller files"
            )
            raise DomainValidationError(msg)
        self._first_minute, self._last_minute = first, last
        if self._window_start is None or record.ts < self._window_start:
            self._window_start = record.ts
        if self._window_end is None or record.ts > self._window_end:
            self._window_end = record.ts
        bucket = self._minutes.setdefault(minute, [0, 0])
        bucket[0] += 1
        if record.status >= 500:
            bucket[1] += 1

    def _add_latency(self, value: float) -> None:
        self._latency_seen += 1
        if self._latency_max is None or value > self._latency_max:
            self._latency_max = value
        if len(self._latencies) < MAX_EXACT_LATENCY_SAMPLES:
            self._latencies.append(value)
            return
        slot = self._rng.randrange(self._latency_seen)
        if slot < MAX_EXACT_LATENCY_SAMPLES:
            self._latencies[slot] = value

    @property
    def latency_samples(self) -> int:
        """Latency samples currently held (at most ``MAX_EXACT_LATENCY_SAMPLES``)."""
        return len(self._latencies)

    def finish(self) -> AuditSummary:
        """Freeze the aggregates into an ``AuditSummary``."""
        return AuditSummary(
            requests=self._requests,
            status_codes=MappingProxyType(dict(self._status_codes)),
            paths=MappingProxyType(dict(self._paths)),
            error_paths=MappingProxyType(dict(self._error_paths)),
            clients=MappingProxyType(dict(self._clients)),
            client_4xx=MappingProxyType(dict(self._client_4xx)),
            sensitive_paths=MappingProxyType(dict(self._sensitive_paths)),
            sensitive_clients=MappingProxyType(dict(self._sensitive_clients)),
            sensitive_requests=self._sensitive_requests,
            latency=latency_stats(self._latencies, self._latency_max),
            minutes=MappingProxyType(
                {m: MinuteBucket(*self._minutes[m]) for m in sorted(self._minutes)}
            ),
            window_start=self._window_start,
            window_end=self._window_end,
        )
