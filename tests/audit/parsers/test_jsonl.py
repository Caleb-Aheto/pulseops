import json
from datetime import UTC, datetime
from typing import Any

import pytest

from pulseops.audit.parsers.jsonl import parse_line
from pulseops.audit.records import LogRecord, ParseRejected

TS = "2026-12-01T10:00:00Z"
UTC_TS = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)


def _parse(**fields: Any) -> LogRecord:  # noqa: ANN401 - arbitrary JSON field values
    result = parse_line(json.dumps(fields))
    assert isinstance(result, LogRecord), result
    return result


def _reject(line: str) -> ParseRejected:
    result = parse_line(line)
    assert isinstance(result, ParseRejected), result
    return result


def test_parses_a_line_with_every_field():
    record = _parse(
        ts=TS,
        status=503,
        method="post",
        path="/api/orders?page=2",
        latency_ms=12.5,
        client_ip="10.0.0.5",
        bytes=512,
    )

    assert record == LogRecord(
        ts=UTC_TS,
        status=503,
        method="POST",
        path="/api/orders",
        latency_ms=12.5,
        client="10.0.0.5",
        bytes_sent=512,
    )


def test_parses_a_minimal_line_with_only_required_fields():
    assert _parse(ts=TS, status=200) == LogRecord(ts=UTC_TS, status=200)


@pytest.mark.parametrize("key", ["ts", "timestamp", "time"])
def test_accepts_each_timestamp_alias(key: str):
    assert _parse(**{key: TS, "status": 200}).ts == UTC_TS


def test_first_timestamp_alias_wins():
    record = _parse(
        ts=TS, timestamp="2000-01-01T00:00:00Z", time="1999-01-01T00:00:00Z", status=200
    )

    assert record.ts == UTC_TS


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({"path": "/a?b=1"}, "/a"),
        ({"url": "/a?b=1"}, "/a"),
        ({"url": "https://shop.example/a/b?c=1#d"}, "/a/b"),
        ({"path": "/p", "url": "/u"}, "/p"),
    ],
)
def test_accepts_path_aliases_and_strips_the_query_string(fields: dict[str, str], expected: str):
    assert _parse(ts=TS, status=200, **fields).path == expected


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({"latency_ms": 250}, 250.0),
        ({"latency_ms": 12.75}, 12.75),
        ({"duration_ms": 40}, 40.0),
        ({"request_time": 0.25}, 250.0),
        ({"request_time": 1}, 1000.0),
        ({"request_time": 0.123}, 123.0),
        ({"latency_ms": 5, "duration_ms": 6, "request_time": 7}, 5.0),
        ({"duration_ms": 6, "request_time": 7}, 6.0),
    ],
)
def test_accepts_latency_aliases_and_converts_seconds_to_ms(
    fields: dict[str, float], expected: float
):
    assert _parse(ts=TS, status=200, **fields).latency_ms == expected


@pytest.mark.parametrize("key", ["client_ip", "remote_addr"])
def test_accepts_each_client_alias(key: str):
    assert _parse(ts=TS, status=200, **{key: "192.0.2.1"}).client == "192.0.2.1"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-12-01T10:00:00", UTC_TS),
        ("2026-12-01 10:00:00", UTC_TS),
        ("2026-12-01T10:00:00Z", UTC_TS),
        ("2026-12-01T10:00:00+00:00", UTC_TS),
        ("2026-12-01T05:00:00-05:00", UTC_TS),
        ("2026-12-01T11:30:00+01:30", UTC_TS),
    ],
)
def test_naive_timestamp_is_utc_and_offsets_are_converted(value: str, expected: datetime):
    record = _parse(ts=value, status=200)

    assert record.ts == expected
    assert record.ts.tzinfo is UTC


def test_null_optional_fields_are_treated_as_absent():
    record = _parse(
        ts=TS, status=200, method=None, path=None, latency_ms=None, client_ip=None, bytes=None
    )

    assert record == LogRecord(ts=UTC_TS, status=200)


def test_null_alias_falls_through_to_the_next_one():
    assert _parse(ts=None, time=TS, status=200).ts == UTC_TS


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ("{not json", "invalid JSON"),
        ("[1, 2, 3]", "not a JSON object"),
        ('"text"', "not a JSON object"),
        ('{"status": 200}', "missing timestamp"),
        ('{"ts": 1733047200, "status": 200}', "ts is not an ISO-8601 string"),
        ('{"ts": "yesterday", "status": 200}', "ts is not an ISO-8601 string"),
        ('{"ts": "0001-01-01T00:00:00+01:00", "status": 200}', "ts is not an ISO-8601 string"),
        (f'{{"ts": "{TS}"}}', "missing status"),
        (f'{{"ts": "{TS}", "status": "200"}}', "status is not an HTTP status code"),
        (f'{{"ts": "{TS}", "status": 200.0}}', "status is not an HTTP status code"),
        (f'{{"ts": "{TS}", "status": true}}', "status is not an HTTP status code"),
        (f'{{"ts": "{TS}", "status": 99}}', "status is not an HTTP status code"),
        (f'{{"ts": "{TS}", "status": 600}}', "status is not an HTTP status code"),
        (f'{{"ts": "{TS}", "status": 200, "method": 1}}', "method is not a non-empty string"),
        (f'{{"ts": "{TS}", "status": 200, "path": ""}}', "path is not a non-empty string"),
        (f'{{"ts": "{TS}", "status": 200, "url": "http://[::1"}}', "path is not a valid URL"),
        (f'{{"ts": "{TS}", "status": 200, "latency_ms": -1}}', "latency_ms is not"),
        (f'{{"ts": "{TS}", "status": 200, "latency_ms": "5"}}', "latency_ms is not"),
        (f'{{"ts": "{TS}", "status": 200, "latency_ms": true}}', "latency_ms is not"),
        (f'{{"ts": "{TS}", "status": 200, "duration_ms": NaN}}', "duration_ms is not"),
        (f'{{"ts": "{TS}", "status": 200, "request_time": Infinity}}', "request_time is not"),
        (f'{{"ts": "{TS}", "status": 200, "client_ip": 5}}', "client_ip is not"),
        (f'{{"ts": "{TS}", "status": 200, "bytes": -1}}', "bytes is not"),
        (f'{{"ts": "{TS}", "status": 200, "bytes": 1.5}}', "bytes is not"),
        (f'{{"ts": "{TS}", "status": 200, "bytes": false}}', "bytes is not"),
    ],
)
def test_malformed_lines_are_rejected(line: str, reason: str):
    assert _reject(line).reason.startswith(reason)


def test_deeply_nested_json_is_rejected_not_raised():
    assert _reject("[" * 10_000).reason == "invalid JSON"


def test_integer_over_the_digit_limit_is_rejected_not_raised():
    assert _reject(f'{{"ts": "{TS}", "status": {"9" * 5000}}}').reason == "invalid JSON"


def test_rejection_reason_never_contains_the_raw_value():
    secret = "s3cr3t-token-value"

    rejected = _reject(f'{{"ts": "{secret}", "status": 200}}')

    assert secret not in rejected.reason
