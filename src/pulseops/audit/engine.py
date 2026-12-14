"""The audit engine: bytes in, ``AuditOutcome`` out (ARCHITECTURE §12.1, ADR-8).

Synchronous and pure: no I/O beyond iterating ``chunks``, no clock and no randomness that
is not seeded. ``AuditService`` runs it through ``asyncio.to_thread`` and persists the result.
"""

import hashlib
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime
from fractions import Fraction
from types import MappingProxyType
from typing import Any, Final

from pulseops.audit.aggregate import Aggregator
from pulseops.audit.parsers import jsonl, nginx
from pulseops.audit.records import ParseRejected, ParseResult
from pulseops.audit.rules import RuleContext, evaluate, max_severity
from pulseops.domain.enums import LogFormat, Severity

MAX_LINE_BYTES: Final = 16 * 1024
_BOM: Final = b"\xef\xbb\xbf"

PARSERS: Final[Mapping[LogFormat, Callable[[str], ParseResult]]] = MappingProxyType(
    {LogFormat.JSONL: jsonl.parse_line, LogFormat.NGINX_COMBINED: nginx.parse_line}
)


@dataclass(frozen=True, slots=True)
class AuditOutcome:
    """Everything one engine run produced; ``rejected`` means the reject ratio was exceeded."""

    log_format: LogFormat
    source_sha256: str
    source_bytes: int
    lines_total: int
    lines_parsed: int
    lines_blank: int
    lines_rejected: int
    window_start: datetime | None
    window_end: datetime | None
    summary: dict[str, Any]
    findings: list[dict[str, Any]]
    max_severity: Severity
    rejected: bool

    @property
    def reject_ratio(self) -> float:
        """``lines_rejected / max(lines_total, 1)`` (§12.1)."""
        return self.lines_rejected / max(self.lines_total, 1)


def _split_lines(
    chunks: Iterable[bytes], on_chunk: Callable[[bytes], None]
) -> Iterator[bytes | None]:
    """Yield each line without its ``\\n`` / ``\\r\\n``; ``None`` for a line over 16 KiB.

    An oversized line is dropped as it streams, so memory stays bounded by the chunk size plus
    ``MAX_LINE_BYTES``. A final line without a trailing newline still counts.
    """
    buffer = bytearray()
    oversized = False
    for chunk in chunks:
        on_chunk(chunk)
        start = 0
        while (end := chunk.find(b"\n", start)) != -1:
            if not oversized:
                buffer += chunk[start:end]
            yield _finish_line(buffer, oversized=oversized)
            buffer.clear()
            oversized = False
            start = end + 1
        if not oversized:
            buffer += chunk[start:]
            # +1 leaves room for a `\r` that the next chunk's `\n` would complete.
            if len(buffer) > MAX_LINE_BYTES + 1:
                oversized = True
                buffer.clear()
    if oversized or buffer:
        yield _finish_line(buffer, oversized=oversized)


def _finish_line(buffer: bytearray, *, oversized: bool) -> bytes | None:
    line = bytes(buffer).removesuffix(b"\r")
    if oversized or len(line) > MAX_LINE_BYTES:
        return None
    return line


def run(
    chunks: Iterable[bytes],
    fmt: LogFormat,
    *,
    top_n: int,
    max_reject_ratio: float,
) -> AuditOutcome:
    """Audit a log stream: split, parse, aggregate and apply the rules (§12.1).

    Exceeding ``max_reject_ratio`` is reported as ``rejected=True``, never raised. A log
    spanning more than 7 days raises ``DomainValidationError`` (§12.3).
    """
    if top_n < 1:
        msg = f"top_n must be at least 1, got {top_n}"
        raise ValueError(msg)
    if not 0 <= max_reject_ratio <= 1:
        msg = f"max_reject_ratio must be between 0 and 1, got {max_reject_ratio}"
        raise ValueError(msg)
    parse = PARSERS[fmt]
    hasher = hashlib.sha256()
    source_bytes = 0

    def track(chunk: bytes) -> None:
        nonlocal source_bytes
        hasher.update(chunk)
        source_bytes += len(chunk)

    aggregator = Aggregator()
    total = parsed = blank = rejected = 0
    for raw in _split_lines(chunks, track):
        total += 1
        if raw is None:
            rejected += 1
            continue
        text = (raw.removeprefix(_BOM) if total == 1 else raw).decode("utf-8", errors="replace")
        if not text.strip():
            blank += 1
            continue
        result = parse(text)
        if isinstance(result, ParseRejected):
            rejected += 1
            continue
        aggregator.add(result)
        parsed += 1

    summary = aggregator.finish()
    # str() first, so that 0.2 means exactly 1/5 rather than the nearest binary float.
    limit = Fraction(str(max_reject_ratio))
    findings = evaluate(RuleContext(summary, total, rejected, limit))
    return AuditOutcome(
        log_format=fmt,
        source_sha256=hasher.hexdigest(),
        source_bytes=source_bytes,
        lines_total=total,
        lines_parsed=parsed,
        lines_blank=blank,
        lines_rejected=rejected,
        window_start=summary.window_start,
        window_end=summary.window_end,
        summary=summary.to_json(top_n),
        findings=[finding.to_json() for finding in findings],
        max_severity=max_severity(findings),
        rejected=Fraction(rejected, max(total, 1)) > limit,
    )
