"""Audit rules AUD001 to AUD007: pure functions over an ``AuditSummary`` (ARCHITECTURE §12.4).

Thresholds are module constants (v0.1). Ratios are exact ``Fraction``s and compared exactly, so
a value exactly at a threshold fires. Evidence holds aggregates only, at most
``EVIDENCE_LIMIT`` items per list (§12.1).
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any, Final

from pulseops.audit.aggregate import OTHER_KEY, AuditSummary, top
from pulseops.domain.enums import Severity

EVIDENCE_LIMIT: Final = 10
RATIO_DECIMALS: Final = 4

# AUD001 high_5xx_rate
HIGH_5XX_MIN_REQUESTS: Final = 100
HIGH_5XX_WARNING_RATIO: Final = Fraction(5, 100)
HIGH_5XX_CRITICAL_RATIO: Final = Fraction(20, 100)
# AUD002 error_burst
BURST_MIN_5XX_PER_MINUTE: Final = 20
BURST_MIN_5XX_RATIO: Final = Fraction(50, 100)
# AUD003 slow_p95
SLOW_P95_WARNING_MS: Final = 1000
SLOW_P95_CRITICAL_MS: Final = 3000
# AUD005 noisy_client
NOISY_MIN_REQUESTS: Final = 1000
NOISY_MIN_SHARE: Final = Fraction(25, 100)
NOISY_4XX_WARNING_RATIO: Final = Fraction(50, 100)
# AUD006 auth_failures
AUTH_MIN_REQUESTS: Final = 100
AUTH_FAILURE_RATIO: Final = Fraction(10, 100)
# AUD007 parse_quality (the upper bound is the run's max_reject_ratio)
PARSE_QUALITY_MIN_RATIO: Final = Fraction(1, 100)

_SEVERITY_ORDER: Final = (Severity.NONE, Severity.INFO, Severity.WARNING, Severity.CRITICAL)


@dataclass(frozen=True, slots=True)
class Finding:
    """One rule hit, in the §12.4 finding shape."""

    rule_id: str
    severity: Severity
    title: str
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_json(self) -> dict[str, Any]:
        """The JSON-ready finding: ``rule_id``, ``severity``, ``title``, ``detail``, ``evidence``."""
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "detail": self.detail,
            "evidence": self.evidence,
        }


@dataclass(frozen=True, slots=True)
class RuleContext:
    """What the rules read: the summary plus the line counters and the reject-ratio limit."""

    summary: AuditSummary
    lines_total: int
    lines_rejected: int
    max_reject_ratio: Fraction


def ratio(part: int, whole: int) -> Fraction:
    """Exact ``part / whole``; ``0`` when ``whole`` is 0."""
    return Fraction(part, whole) if whole else Fraction(0)


def _round(value: Fraction) -> float:
    return round(float(value), RATIO_DECIMALS)


def _pct(value: Fraction) -> str:
    return f"{float(value):.2%}"


def _plural(count: int, one: str, many: str) -> str:
    """``count`` and the wording that agrees with it."""
    return f"{count} {one if count == 1 else many}"


def high_5xx_rate(ctx: RuleContext) -> Finding | None:
    """AUD001: ≥ 100 requests and 5xx ratio ≥ 5 % (warning), ≥ 20 % (critical)."""
    s = ctx.summary
    if s.requests < HIGH_5XX_MIN_REQUESTS:
        return None
    rate = ratio(s.responses_5xx, s.requests)
    if rate < HIGH_5XX_WARNING_RATIO:
        return None
    critical = rate >= HIGH_5XX_CRITICAL_RATIO
    threshold = HIGH_5XX_CRITICAL_RATIO if critical else HIGH_5XX_WARNING_RATIO
    return Finding(
        rule_id="AUD001",
        severity=Severity.CRITICAL if critical else Severity.WARNING,
        title="High 5xx rate",
        detail=(
            f"{s.responses_5xx} of {s.requests} requests ({_pct(rate)}) returned 5xx; "
            f"the threshold is {_pct(threshold)}."
        ),
        evidence={
            "requests": s.requests,
            "responses_5xx": s.responses_5xx,
            "error_rate_5xx": _round(rate),
            "top_error_paths": [
                {"path": k, "count": v} for k, v in top(s.error_paths, EVIDENCE_LIMIT)
            ],
        },
    )


def error_burst(ctx: RuleContext) -> Finding | None:
    """AUD002: any minute with ≥ 20 5xx responses and ≥ 50 % 5xx (critical)."""
    bursts = [
        (minute, bucket)
        for minute, bucket in ctx.summary.minutes.items()
        if bucket.responses_5xx >= BURST_MIN_5XX_PER_MINUTE
        and ratio(bucket.responses_5xx, bucket.requests) >= BURST_MIN_5XX_RATIO
    ]
    if not bursts:
        return None
    worst = sorted(bursts, key=lambda item: (-item[1].responses_5xx, item[0]))
    whose = "its" if len(bursts) == 1 else "their"
    return Finding(
        rule_id="AUD002",
        severity=Severity.CRITICAL,
        title="5xx error burst",
        detail=(
            f"{_plural(len(bursts), 'minute', 'minutes')} had at least "
            f"{BURST_MIN_5XX_PER_MINUTE} 5xx responses making up at least "
            f"{_pct(BURST_MIN_5XX_RATIO)} of {whose} requests."
        ),
        evidence={
            "burst_minutes": len(bursts),
            "minutes": [
                {
                    "minute": minute.isoformat(),
                    "requests": bucket.requests,
                    "responses_5xx": bucket.responses_5xx,
                }
                for minute, bucket in worst[:EVIDENCE_LIMIT]
            ],
        },
    )


def slow_p95(ctx: RuleContext) -> Finding | None:
    """AUD003: latency present and p95 ≥ 1000 ms (warning), ≥ 3000 ms (critical)."""
    latency = ctx.summary.latency
    if latency is None or latency.p95 < SLOW_P95_WARNING_MS:
        return None
    critical = latency.p95 >= SLOW_P95_CRITICAL_MS
    threshold = SLOW_P95_CRITICAL_MS if critical else SLOW_P95_WARNING_MS
    return Finding(
        rule_id="AUD003",
        severity=Severity.CRITICAL if critical else Severity.WARNING,
        title="Slow p95 latency",
        detail=f"p95 latency is {latency.p95:g} ms; the threshold is {threshold} ms.",
        evidence={
            "p50": latency.p50,
            "p95": latency.p95,
            "p99": latency.p99,
            "max": latency.max,
        },
    )


def sensitive_path_scan(ctx: RuleContext) -> Finding | None:
    """AUD004: any request to a sensitive path such as ``/.env`` or ``/wp-admin`` (warning)."""
    s = ctx.summary
    if s.sensitive_requests == 0:
        return None
    return Finding(
        rule_id="AUD004",
        severity=Severity.WARNING,
        title="Sensitive path scan",
        detail=(
            _plural(
                s.sensitive_requests,
                "request targeted a sensitive path",
                "requests targeted sensitive paths",
            )
            + "."
        ),
        evidence={
            "requests": s.sensitive_requests,
            "paths": [{"path": k, "count": v} for k, v in top(s.sensitive_paths, EVIDENCE_LIMIT)],
            "clients": [
                {"client": k, "count": v} for k, v in top(s.sensitive_clients, EVIDENCE_LIMIT)
            ],
        },
    )


def noisy_client(ctx: RuleContext) -> Finding | None:
    """AUD005: a client sends ≥ 25 % of ≥ 1000 requests (info; warning if its 4xx ≥ 50 %).

    The ``__other__`` overflow bucket is not a client and never qualifies.
    """
    s = ctx.summary
    if s.requests < NOISY_MIN_REQUESTS:
        return None
    noisy = [
        (client, count, s.client_4xx.get(client, 0))
        for client, count in top(s.clients, len(s.clients))
        if client != OTHER_KEY and ratio(count, s.requests) >= NOISY_MIN_SHARE
    ]
    if not noisy:
        return None
    warning = any(ratio(c4xx, count) >= NOISY_4XX_WARNING_RATIO for _, count, c4xx in noisy)
    return Finding(
        rule_id="AUD005",
        severity=Severity.WARNING if warning else Severity.INFO,
        title="Noisy client",
        detail=(
            f"{_plural(len(noisy), 'client', 'clients each')} sent at least "
            f"{_pct(NOISY_MIN_SHARE)} of {s.requests} requests."
        ),
        evidence={
            "requests": s.requests,
            "clients": [
                {
                    "client": client,
                    "count": count,
                    "share": _round(ratio(count, s.requests)),
                    "responses_4xx": c4xx,
                    "rate_4xx": _round(ratio(c4xx, count)),
                }
                for client, count, c4xx in noisy[:EVIDENCE_LIMIT]
            ],
        },
    )


def auth_failures(ctx: RuleContext) -> Finding | None:
    """AUD006: 401 + 403 responses ≥ 10 % of ≥ 100 requests (warning)."""
    s = ctx.summary
    if s.requests < AUTH_MIN_REQUESTS:
        return None
    r401 = s.status_codes.get(401, 0)
    r403 = s.status_codes.get(403, 0)
    rate = ratio(r401 + r403, s.requests)
    if rate < AUTH_FAILURE_RATIO:
        return None
    return Finding(
        rule_id="AUD006",
        severity=Severity.WARNING,
        title="Authentication failures",
        detail=(
            f"{r401 + r403} of {s.requests} requests ({_pct(rate)}) returned 401 or 403; "
            f"the threshold is {_pct(AUTH_FAILURE_RATIO)}."
        ),
        evidence={
            "requests": s.requests,
            "responses_401": r401,
            "responses_403": r403,
            "auth_failure_rate": _round(rate),
        },
    )


def parse_quality(ctx: RuleContext) -> Finding | None:
    """AUD007: 1 % ≤ rejected / max(total, 1) ≤ the run's max reject ratio (info)."""
    rate = Fraction(ctx.lines_rejected, max(ctx.lines_total, 1))
    if not PARSE_QUALITY_MIN_RATIO <= rate <= ctx.max_reject_ratio:
        return None
    return Finding(
        rule_id="AUD007",
        severity=Severity.INFO,
        title="Parse quality",
        detail=(
            f"{ctx.lines_rejected} of {ctx.lines_total} lines ({_pct(rate)}) could not be parsed."
        ),
        evidence={
            "lines_total": ctx.lines_total,
            "lines_rejected": ctx.lines_rejected,
            "reject_ratio": _round(rate),
        },
    )


type Rule = Callable[[RuleContext], Finding | None]

RULES: Final[tuple[Rule, ...]] = (
    high_5xx_rate,
    error_burst,
    slow_p95,
    sensitive_path_scan,
    noisy_client,
    auth_failures,
    parse_quality,
)


def evaluate(ctx: RuleContext) -> list[Finding]:
    """Run every rule in ID order and return the findings that fired."""
    return [finding for rule in RULES if (finding := rule(ctx)) is not None]


def max_severity(findings: Iterable[Finding]) -> Severity:
    """The highest severity among ``findings``, or ``Severity.NONE``."""
    return max((f.severity for f in findings), key=_SEVERITY_ORDER.index, default=Severity.NONE)
