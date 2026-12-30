from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from fractions import Fraction

import pytest

from pulseops.audit.aggregate import OTHER_KEY, AuditSummary, LatencyStats, MinuteBucket
from pulseops.audit.rules import (
    RULES,
    Finding,
    RuleContext,
    auth_failures,
    error_burst,
    evaluate,
    high_5xx_rate,
    max_severity,
    noisy_client,
    parse_quality,
    ratio,
    sensitive_path_scan,
    slow_p95,
)
from pulseops.domain.enums import Severity

T0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)


def _summary(
    *,
    status_codes: Mapping[int, int] | None = None,
    error_paths: Mapping[str, int] | None = None,
    clients: Mapping[str, int] | None = None,
    client_4xx: Mapping[str, int] | None = None,
    sensitive_paths: Mapping[str, int] | None = None,
    sensitive_clients: Mapping[str, int] | None = None,
    latency: LatencyStats | None = None,
    minutes: Mapping[datetime, MinuteBucket] | None = None,
) -> AuditSummary:
    codes = dict(status_codes or {})
    sensitive = dict(sensitive_paths or {})
    return AuditSummary(
        requests=sum(codes.values()),
        status_codes=codes,
        paths={},
        error_paths=dict(error_paths or {}),
        clients=dict(clients or {}),
        client_4xx=dict(client_4xx or {}),
        sensitive_paths=sensitive,
        sensitive_clients=dict(sensitive_clients or {}),
        sensitive_requests=sum(sensitive.values()),
        latency=latency,
        minutes=dict(minutes or {}),
        window_start=None,
        window_end=None,
    )


def _ctx(
    summary: AuditSummary | None = None,
    *,
    lines_total: int = 0,
    lines_rejected: int = 0,
    max_reject_ratio: Fraction = Fraction(1, 5),
) -> RuleContext:
    return RuleContext(summary or _summary(), lines_total, lines_rejected, max_reject_ratio)


def _codes(requests: int, **by_status: int) -> dict[int, int]:
    """``requests`` responses in total: the given ``sNNN=count`` codes, the rest 200."""
    codes = {int(key[1:]): count for key, count in by_status.items()}
    codes[200] = requests - sum(codes.values())
    return codes


def _latency(p95: float) -> LatencyStats:
    return LatencyStats(p50=p95 / 2, p95=p95, p99=p95, max=p95)


# --------------------------------------------------------------------------- AUD001


@pytest.mark.parametrize(
    ("requests", "errors", "expected"),
    [
        (100, 5, Severity.WARNING),  # exactly 5 %
        (100, 4, None),  # just under 5 %
        (100, 19, Severity.WARNING),  # just under 20 %
        (100, 20, Severity.CRITICAL),  # exactly 20 %
        (1000, 999, Severity.CRITICAL),
        (99, 99, None),  # under the 100-request minimum
        (0, 0, None),
    ],
)
def test_high_5xx_rate_thresholds(requests: int, errors: int, expected: Severity | None):
    finding = high_5xx_rate(_ctx(_summary(status_codes=_codes(requests, s503=errors))))

    assert (finding.severity if finding else None) == expected


def test_high_5xx_rate_evidence_lists_top_error_paths():
    error_paths = {f"/p{i:02d}": i for i in range(1, 13)}
    summary = _summary(status_codes=_codes(200, s500=78), error_paths=error_paths)

    finding = high_5xx_rate(_ctx(summary))

    assert finding is not None
    assert finding.rule_id == "AUD001"
    assert finding.evidence["requests"] == 200
    assert finding.evidence["responses_5xx"] == 78
    assert finding.evidence["error_rate_5xx"] == 0.39
    assert len(finding.evidence["top_error_paths"]) == 10
    assert finding.evidence["top_error_paths"][0] == {"path": "/p12", "count": 12}
    assert finding.detail == "78 of 200 requests (39.00%) returned 5xx; the threshold is 20.00%."


# --------------------------------------------------------------------------- AUD002


@pytest.mark.parametrize(
    ("requests", "errors", "fires"),
    [
        (40, 20, True),  # exactly 20 errors and exactly 50 %
        (20, 20, True),
        (41, 20, False),  # 20 errors but under 50 %
        (19, 19, False),  # 100 % but under 20 errors
        (100, 49, False),
        (100, 50, True),
    ],
)
def test_error_burst_thresholds(requests: int, errors: int, fires: bool):
    summary = _summary(minutes={T0: MinuteBucket(requests, errors)})

    finding = error_burst(_ctx(summary))

    assert (finding is not None) is fires
    if finding is not None:
        assert finding.severity is Severity.CRITICAL


def test_error_burst_reports_the_worst_minutes_first_and_at_most_ten():
    minutes = {T0 + timedelta(minutes=i): MinuteBucket(40, 20 + i % 5) for i in range(12)}
    minutes[T0 + timedelta(minutes=20)] = MinuteBucket(100, 10)  # not a burst

    finding = error_burst(_ctx(_summary(minutes=minutes)))

    assert finding is not None
    assert finding.evidence["burst_minutes"] == 12
    listed = finding.evidence["minutes"]
    assert len(listed) == 10
    assert listed[0] == {"minute": "2026-12-01T10:04:00+00:00", "requests": 40, "responses_5xx": 24}
    assert listed[1]["minute"] == "2026-12-01T10:09:00+00:00"


@pytest.mark.parametrize(
    ("bursts", "expected"),
    [
        (
            1,
            "1 minute had at least 20 5xx responses making up at least 50.00% of its requests.",
        ),
        (
            2,
            "2 minutes had at least 20 5xx responses making up at least 50.00% of their requests.",
        ),
    ],
)
def test_error_burst_detail_agrees_with_the_number_of_minutes(bursts: int, expected: str):
    minutes = {T0 + timedelta(minutes=i): MinuteBucket(20, 20) for i in range(bursts)}

    finding = error_burst(_ctx(_summary(minutes=minutes)))

    assert finding is not None
    assert finding.detail == expected


def test_error_burst_does_not_fire_without_minutes():
    assert error_burst(_ctx()) is None


# --------------------------------------------------------------------------- AUD003


@pytest.mark.parametrize(
    ("p95", "expected"),
    [
        (999.999, None),
        (1000.0, Severity.WARNING),  # exactly at the warning threshold
        (2999.999, Severity.WARNING),
        (3000.0, Severity.CRITICAL),  # exactly at the critical threshold
        (12_000.0, Severity.CRITICAL),
    ],
)
def test_slow_p95_thresholds(p95: float, expected: Severity | None):
    finding = slow_p95(_ctx(_summary(latency=_latency(p95))))

    assert (finding.severity if finding else None) == expected


def test_slow_p95_needs_latency():
    assert slow_p95(_ctx(_summary(status_codes=_codes(1000)))) is None


def test_slow_p95_evidence_is_the_latency_summary():
    finding = slow_p95(_ctx(_summary(latency=LatencyStats(10.0, 1500.5, 2000.0, 9000.0))))

    assert finding is not None
    assert finding.evidence == {"p50": 10.0, "p95": 1500.5, "p99": 2000.0, "max": 9000.0}
    assert finding.detail == "p95 latency is 1500.5 ms; the threshold is 1000 ms."


# --------------------------------------------------------------------------- AUD004


def test_sensitive_path_scan_does_not_fire_without_sensitive_requests():
    assert sensitive_path_scan(_ctx(_summary(status_codes=_codes(500)))) is None


def test_sensitive_path_scan_fires_on_a_single_request():
    summary = _summary(sensitive_paths={"/.env": 1}, sensitive_clients={"203.0.113.66": 1})

    finding = sensitive_path_scan(_ctx(summary))

    assert finding is not None
    assert finding.severity is Severity.WARNING
    assert finding.evidence == {
        "requests": 1,
        "paths": [{"path": "/.env", "count": 1}],
        "clients": [{"client": "203.0.113.66", "count": 1}],
    }


@pytest.mark.parametrize(
    ("requests", "expected"),
    [
        (1, "1 request targeted a sensitive path."),
        (2, "2 requests targeted sensitive paths."),
    ],
)
def test_sensitive_path_scan_detail_agrees_with_the_number_of_requests(
    requests: int, expected: str
):
    finding = sensitive_path_scan(_ctx(_summary(sensitive_paths={"/.env": requests})))

    assert finding is not None
    assert finding.detail == expected


def test_sensitive_path_scan_evidence_is_capped_at_ten_items():
    summary = _summary(
        sensitive_paths={f"/.env{i}": 1 for i in range(15)},
        sensitive_clients={f"10.0.0.{i}": 1 for i in range(15)},
    )

    finding = sensitive_path_scan(_ctx(summary))

    assert finding is not None
    assert finding.evidence["requests"] == 15
    assert len(finding.evidence["paths"]) == len(finding.evidence["clients"]) == 10


# --------------------------------------------------------------------------- AUD005


@pytest.mark.parametrize(
    ("requests", "client_count", "client_4xx", "expected"),
    [
        (1000, 250, 0, Severity.INFO),  # exactly 25 % of exactly 1000
        (1000, 249, 0, None),  # just under 25 %
        (999, 999, 999, None),  # under the 1000-request minimum
        (1000, 250, 125, Severity.WARNING),  # 4xx exactly 50 %
        (1000, 250, 124, Severity.INFO),  # 4xx just under 50 %
        (4000, 4000, 4000, Severity.WARNING),
    ],
)
def test_noisy_client_thresholds(
    requests: int, client_count: int, client_4xx: int, expected: Severity | None
):
    summary = _summary(
        status_codes=_codes(requests),
        clients={"198.51.100.7": client_count},
        client_4xx={"198.51.100.7": client_4xx},
    )

    finding = noisy_client(_ctx(summary))

    assert (finding.severity if finding else None) == expected


@pytest.mark.parametrize(
    ("clients", "expected"),
    [
        ({"a": 400}, "1 client sent at least 25.00% of 1000 requests."),
        ({"a": 400, "b": 300}, "2 clients each sent at least 25.00% of 1000 requests."),
    ],
)
def test_noisy_client_detail_agrees_with_the_number_of_clients(
    clients: dict[str, int], expected: str
):
    finding = noisy_client(_ctx(_summary(status_codes=_codes(1000), clients=clients)))

    assert finding is not None
    assert finding.detail == expected


def test_noisy_client_ignores_the_overflow_bucket():
    summary = _summary(status_codes=_codes(1000), clients={OTHER_KEY: 900, "a": 100})

    assert noisy_client(_ctx(summary)) is None


def test_noisy_client_lists_every_qualifying_client():
    summary = _summary(
        status_codes=_codes(1000, s404=300),
        clients={"a": 400, "b": 300, "c": 200, OTHER_KEY: 100},
        client_4xx={"b": 300},
    )

    finding = noisy_client(_ctx(summary))

    assert finding is not None
    assert finding.severity is Severity.WARNING  # b's 4xx ratio is 100 %
    assert finding.evidence == {
        "requests": 1000,
        "clients": [
            {"client": "a", "count": 400, "share": 0.4, "responses_4xx": 0, "rate_4xx": 0.0},
            {"client": "b", "count": 300, "share": 0.3, "responses_4xx": 300, "rate_4xx": 1.0},
        ],
    }


# --------------------------------------------------------------------------- AUD006


@pytest.mark.parametrize(
    ("requests", "r401", "r403", "fires"),
    [
        (100, 6, 4, True),  # exactly 10 %
        (100, 5, 4, False),  # just under 10 %
        (100, 10, 0, True),
        (100, 0, 10, True),
        (99, 50, 49, False),  # under the 100-request minimum
    ],
)
def test_auth_failures_thresholds(requests: int, r401: int, r403: int, fires: bool):
    summary = _summary(status_codes=_codes(requests, s401=r401, s403=r403))

    finding = auth_failures(_ctx(summary))

    assert (finding is not None) is fires
    if finding is not None:
        assert finding.severity is Severity.WARNING
        assert finding.evidence["responses_401"] == r401
        assert finding.evidence["responses_403"] == r403


# --------------------------------------------------------------------------- AUD007


@pytest.mark.parametrize(
    ("total", "rejected", "fires"),
    [
        (100, 1, True),  # exactly 1 %
        (101, 1, False),  # just under 1 %
        (100, 20, True),  # exactly at max_reject_ratio (20 %)
        (100, 21, False),  # over it: the run is rejected instead
        (100, 0, False),
        (0, 0, False),
    ],
)
def test_parse_quality_thresholds(total: int, rejected: int, fires: bool):
    finding = parse_quality(_ctx(lines_total=total, lines_rejected=rejected))

    assert (finding is not None) is fires
    if finding is not None:
        assert finding.severity is Severity.INFO
        assert finding.evidence == {
            "lines_total": total,
            "lines_rejected": rejected,
            "reject_ratio": round(rejected / total, 4),
        }


def test_parse_quality_upper_bound_is_the_runs_max_reject_ratio():
    ctx = _ctx(lines_total=100, lines_rejected=5, max_reject_ratio=Fraction(4, 100))

    assert parse_quality(ctx) is None


# --------------------------------------------------------------------------- evaluation


def test_evaluate_runs_rules_in_id_order():
    summary = _summary(
        status_codes=_codes(200, s500=60, s401=30),
        latency=_latency(5000.0),
        sensitive_paths={"/.env": 1},
    )

    findings = evaluate(_ctx(summary, lines_total=200, lines_rejected=10))

    assert [f.rule_id for f in findings] == ["AUD001", "AUD003", "AUD004", "AUD006", "AUD007"]
    assert len(RULES) == 7


def test_evaluate_returns_nothing_for_a_quiet_log():
    assert evaluate(_ctx(_summary(status_codes=_codes(500)), lines_total=500)) == []


@pytest.mark.parametrize(
    ("severities", "expected"),
    [
        ([], Severity.NONE),
        ([Severity.INFO], Severity.INFO),
        ([Severity.INFO, Severity.CRITICAL, Severity.WARNING], Severity.CRITICAL),
        ([Severity.WARNING, Severity.INFO], Severity.WARNING),
    ],
)
def test_max_severity(severities: list[Severity], expected: Severity):
    findings = [Finding("AUD000", severity, "t", "d") for severity in severities]

    assert max_severity(findings) is expected


def test_finding_to_json_has_the_documented_shape():
    finding = Finding("AUD004", Severity.WARNING, "Title", "Detail.", {"requests": 1})

    assert finding.to_json() == {
        "rule_id": "AUD004",
        "severity": "warning",
        "title": "Title",
        "detail": "Detail.",
        "evidence": {"requests": 1},
    }


def test_ratio_of_zero_whole_is_zero():
    assert ratio(5, 0) == 0
    assert ratio(1, 3) == Fraction(1, 3)
