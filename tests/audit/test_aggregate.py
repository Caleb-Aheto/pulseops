from datetime import UTC, datetime, timedelta

import pytest

from pulseops.audit import aggregate
from pulseops.audit.aggregate import (
    MAX_DISTINCT_KEYS,
    MAX_EXACT_LATENCY_SAMPLES,
    MAX_MINUTE_BUCKETS,
    OTHER_KEY,
    Aggregator,
    AuditSummary,
    LatencyStats,
    MinuteBucket,
    is_sensitive_path,
    latency_stats,
    top,
)
from pulseops.audit.records import LogRecord
from pulseops.core.errors import DomainValidationError
from pulseops.domain.stats import percentile

T0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)


def _record(
    *,
    status: int = 200,
    path: str | None = "/",
    client: str | None = "10.0.0.1",
    latency_ms: float | None = None,
    ts: datetime = T0,
) -> LogRecord:
    return LogRecord(ts=ts, status=status, path=path, client=client, latency_ms=latency_ms)


def _summarize(*records: LogRecord) -> AuditSummary:
    aggregator = Aggregator()
    for record in records:
        aggregator.add(record)
    return aggregator.finish()


def test_counts_requests_status_codes_classes_and_rates():
    statuses = [200] * 6 + [301, 404, 401, 503]
    summary = _summarize(*(_record(status=s) for s in statuses))

    data = summary.to_json(top_n=10)

    assert data["requests"] == 10
    assert data["status_classes"] == {"1xx": 0, "2xx": 6, "3xx": 1, "4xx": 2, "5xx": 1}
    assert data["status_codes"] == {"200": 6, "301": 1, "401": 1, "404": 1, "503": 1}
    assert list(data["status_codes"]) == ["200", "301", "401", "404", "503"]
    assert data["error_rate_5xx"] == 0.1
    assert data["rate_4xx"] == 0.2
    assert (summary.responses_4xx, summary.responses_5xx) == (2, 1)


def test_rates_are_rounded_to_four_decimals():
    summary = _summarize(_record(status=500), _record(), _record())

    assert summary.to_json(top_n=10)["error_rate_5xx"] == 0.3333


def test_empty_summary_has_zero_counts_and_null_latency_and_window():
    data = Aggregator().finish().to_json(top_n=10)

    assert data == {
        "requests": 0,
        "status_classes": {"1xx": 0, "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0},
        "status_codes": {},
        "error_rate_5xx": 0.0,
        "rate_4xx": 0.0,
        "top_paths": [],
        "top_error_paths": [],
        "top_clients": [],
        "latency_ms": None,
        "peak_rpm": 0,
        "window_start": None,
        "window_end": None,
    }


def test_top_lists_sort_by_count_then_key_and_honour_top_n():
    records = [
        *(_record(path="/b", client="b") for _ in range(3)),
        *(_record(path="/a", client="a") for _ in range(3)),
        *(_record(path="/c", client="c", status=502) for _ in range(5)),
        _record(path="/d", client="d"),
    ]
    data = _summarize(*records).to_json(top_n=3)

    assert data["top_paths"] == [
        {"path": "/c", "count": 5},
        {"path": "/a", "count": 3},
        {"path": "/b", "count": 3},
    ]
    assert data["top_clients"] == [
        {"client": "c", "count": 5},
        {"client": "a", "count": 3},
        {"client": "b", "count": 3},
    ]
    assert data["top_error_paths"] == [{"path": "/c", "count": 5}]


def test_records_without_path_or_client_are_counted_but_not_keyed():
    summary = _summarize(_record(path=None, client=None, status=500))

    assert summary.requests == 1
    assert summary.paths == {}
    assert summary.error_paths == {}
    assert summary.clients == {}


def test_twenty_thousand_distinct_paths_keep_at_most_10001_keys():
    aggregator = Aggregator()
    for i in range(20_000):
        aggregator.add(_record(path=f"/p/{i}", client=f"c{i}", status=500))

    summary = aggregator.finish()

    assert len(summary.paths) <= MAX_DISTINCT_KEYS + 1
    assert len(summary.paths) == 10_001
    assert summary.paths[OTHER_KEY] == 10_000
    assert len(summary.error_paths) == 10_001
    assert len(summary.clients) == 10_001
    assert summary.clients[OTHER_KEY] == 10_000
    assert sum(summary.paths.values()) == summary.requests == 20_000


def test_known_keys_keep_counting_after_the_cap():
    aggregator = Aggregator()
    for i in range(MAX_DISTINCT_KEYS):
        aggregator.add(_record(path=f"/p/{i}"))
    aggregator.add(_record(path="/p/0"))
    aggregator.add(_record(path="/new"))

    summary = aggregator.finish()

    assert summary.paths["/p/0"] == 2
    assert summary.paths[OTHER_KEY] == 1
    assert "/new" not in summary.paths


def test_client_4xx_counts_fold_with_their_client():
    aggregator = Aggregator()
    for i in range(MAX_DISTINCT_KEYS):
        aggregator.add(_record(client=f"c{i}"))
    aggregator.add(_record(client="late", status=404))
    aggregator.add(_record(client="c1", status=429))
    aggregator.add(_record(client="c2", status=500))

    summary = aggregator.finish()

    assert summary.client_4xx == {OTHER_KEY: 1, "c1": 1}


def test_latency_percentiles_are_exact_below_the_sample_cap():
    values = [float(v) for v in range(1, 101)]
    summary = _summarize(*(_record(latency_ms=v) for v in reversed(values)), _record())

    assert summary.latency == LatencyStats(p50=50.0, p95=95.0, p99=99.0, max=100.0)
    assert summary.to_json(top_n=10)["latency_ms"] == {
        "p50": 50.0,
        "p95": 95.0,
        "p99": 99.0,
        "max": 100.0,
    }


def test_latency_is_none_without_any_latency_field():
    assert _summarize(_record(), _record()).latency is None


def test_latency_stats_of_no_samples_is_none():
    assert latency_stats([], None) is None
    assert latency_stats([1.0], 1.0) == LatencyStats(1.0, 1.0, 1.0, 1.0)


def test_latency_switches_to_a_seeded_reservoir_past_the_cap(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(aggregate, "MAX_EXACT_LATENCY_SAMPLES", 100)
    values = [float((i * 37) % 1000) for i in range(1000)]

    first, second = Aggregator(), Aggregator()
    for value in values:
        first.add(_record(latency_ms=value))
        second.add(_record(latency_ms=value))
    a, b = first.finish(), second.finish()

    assert first.latency_samples == 100
    assert a.latency == b.latency  # deterministic: same seed, same input, same sample
    assert a.latency is not None
    assert a.latency.max == 999.0  # the maximum stays exact
    assert a.latency.p50 != percentile(values[:100], 50)  # later values were sampled in
    assert 300 <= a.latency.p50 <= 700  # and the sample stays representative


def test_latency_reservoir_holds_exactly_the_documented_cap():
    aggregator = Aggregator()
    record = _record(path=None, client=None, latency_ms=1.0)
    for _ in range(MAX_EXACT_LATENCY_SAMPLES + 10):
        aggregator.add(record)

    assert aggregator.latency_samples == MAX_EXACT_LATENCY_SAMPLES == 50_000


def test_minute_buckets_window_and_peak_rpm():
    records = [
        _record(ts=T0 + timedelta(seconds=90), status=500),
        _record(ts=T0 + timedelta(seconds=5)),
        _record(ts=T0 + timedelta(seconds=70)),
        _record(ts=T0 + timedelta(seconds=61), status=503),
    ]
    summary = _summarize(*records)
    data = summary.to_json(top_n=10)

    assert summary.minutes == {
        T0: MinuteBucket(requests=1, responses_5xx=0),
        T0 + timedelta(minutes=1): MinuteBucket(requests=3, responses_5xx=2),
    }
    assert list(summary.minutes) == sorted(summary.minutes)
    assert data["peak_rpm"] == 3
    assert data["window_start"] == "2026-12-01T10:00:05+00:00"
    assert data["window_end"] == "2026-12-01T10:01:30+00:00"


def test_seven_days_of_minute_buckets_are_accepted():
    last = T0 + timedelta(minutes=MAX_MINUTE_BUCKETS - 1, seconds=59)

    summary = _summarize(_record(ts=T0), _record(ts=last))

    assert summary.window_end == last


@pytest.mark.parametrize(
    "order",
    [
        (T0, T0 + timedelta(minutes=MAX_MINUTE_BUCKETS)),
        (T0 + timedelta(minutes=MAX_MINUTE_BUCKETS), T0),
    ],
)
def test_a_span_over_seven_days_is_rejected(order: tuple[datetime, datetime]):
    aggregator = Aggregator()
    aggregator.add(_record(ts=order[0]))

    with pytest.raises(DomainValidationError, match="spans more than 10080 minutes"):
        aggregator.add(_record(ts=order[1]))


@pytest.mark.parametrize(
    ("path", "sensitive"),
    [
        ("/.env", True),
        ("/.env.backup", True),
        ("/.git/config", True),
        ("/WP-ADMIN/install.php", True),
        ("/wp-login.php", True),
        ("/phpmyadmin/index.php", True),
        ("/.aws/credentials", True),
        ("/etc/passwd", True),
        ("/server-status", True),
        ("/", False),
        ("/api/.env", False),
        ("/.git", False),
        ("/environment", False),
    ],
)
def test_sensitive_paths_match_by_case_insensitive_prefix(path: str, sensitive: bool):
    assert is_sensitive_path(path) is sensitive


def test_sensitive_requests_are_counted_by_path_and_client():
    summary = _summarize(
        _record(path="/.env", client="203.0.113.66", status=404),
        _record(path="/.env", client="203.0.113.66", status=404),
        _record(path="/wp-login.php", client=None, status=404),
        _record(path="/home"),
    )

    assert summary.sensitive_requests == 3
    assert summary.sensitive_paths == {"/.env": 2, "/wp-login.php": 1}
    assert summary.sensitive_clients == {"203.0.113.66": 2}


def test_top_breaks_ties_by_key():
    assert top({"b": 1, "a": 1, "c": 2}, 2) == [("c", 2), ("a", 1)]
