from datetime import UTC, datetime

import pytest

from pulseops.audit.parsers.nginx import parse_line, parse_time_local
from pulseops.audit.records import LogRecord, ParseRejected

LINE = (
    '203.0.113.9 - alice [01/Dec/2026:11:00:00 +0100] "GET /api/orders?page=2 HTTP/1.1" '
    '200 512 "https://ref.example/" "Mozilla/5.0 (X11)"'
)
UTC_TS = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)


def _parse(line: str) -> LogRecord:
    result = parse_line(line)
    assert isinstance(result, LogRecord), result
    return result


def test_parses_a_combined_line():
    assert _parse(LINE) == LogRecord(
        ts=UTC_TS,
        status=200,
        method="GET",
        path="/api/orders",
        latency_ms=None,
        client="203.0.113.9",
        bytes_sent=512,
    )


@pytest.mark.parametrize(
    ("suffix", "expected"),
    [(" 0.250", 250.0), (" 1", 1000.0), (" 0.123", 123.0), (" 0.000", 0.0), (" -", None)],
)
def test_trailing_request_time_is_converted_from_seconds_to_ms(suffix: str, expected: float | None):
    assert _parse(LINE + suffix).latency_ms == expected


def test_query_string_is_stripped_from_the_request_target():
    line = LINE.replace("/api/orders?page=2", "/search?q=secret&token=abc")

    assert _parse(line).path == "/search"


@pytest.mark.parametrize(
    ("time_local", "expected"),
    [
        ("01/Dec/2026:11:00:00 +0100", UTC_TS),
        ("01/Dec/2026:03:00:00 -0700", UTC_TS),
        ("01/Dec/2026:10:00:00 +0000", UTC_TS),
        ("01/dec/2026:10:00:00 +0000", UTC_TS),
        ("01/Dec/2026:15:30:00 +0530", UTC_TS),
    ],
)
def test_time_local_is_converted_to_utc(time_local: str, expected: datetime):
    ts = parse_time_local(time_local)

    assert ts == expected
    assert ts is not None
    assert ts.tzinfo is UTC


@pytest.mark.parametrize(
    "time_local",
    [
        "01/Foo/2026:10:00:00 +0000",
        "31/Feb/2026:10:00:00 +0000",
        "01/Dec/2026:25:00:00 +0000",
        "01/Dec/2026:10:00:00 +9900",
        "01/Dec/2026:10:00:00",
        "2026-12-01T10:00:00Z",
        "01/Jan/0001:00:00:00 +0100",
    ],
)
def test_malformed_time_local_is_none(time_local: str):
    assert parse_time_local(time_local) is None


def test_dash_fields_become_none():
    line = '- - - [01/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 - "-" "-"'

    record = _parse(line)

    assert record.client is None
    assert record.bytes_sent is None


@pytest.mark.parametrize("raw_request", ["-", "\\x16\\x03\\x01", "", "GET", "/ HTTP/1.1 extra x"])
def test_unparseable_request_keeps_the_line_without_method_or_path(raw_request: str):
    line = f'10.0.0.1 - - [01/Dec/2026:10:00:00 +0000] "{raw_request}" 400 0 "-" "-"'

    record = _parse(line)

    assert (record.status, record.method, record.path) == (400, None, None)


def test_http09_request_without_protocol_is_parsed():
    line = '10.0.0.1 - - [01/Dec/2026:10:00:00 +0000] "get /old" 200 1 "-" "-"'

    assert (_parse(line).method, _parse(line).path) == ("GET", "/old")


def test_invalid_request_target_keeps_the_method_only():
    line = '10.0.0.1 - - [01/Dec/2026:10:00:00 +0000] "GET http://[::1 HTTP/1.1" 400 0 "-" "-"'

    assert (_parse(line).method, _parse(line).path) == ("GET", None)


def test_escaped_quotes_inside_quoted_fields_are_accepted():
    line = LINE.replace('"Mozilla/5.0 (X11)"', '"evil \\"agent\\" 1.0"')

    assert _parse(line).status == 200


def test_trailing_whitespace_is_ignored():
    assert _parse(LINE + " 0.5   ").latency_ms == 500.0


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ("not an nginx line", "does not match"),
        (LINE.replace('"Mozilla/5.0 (X11)"', ""), "does not match"),
        (LINE + " 0.1 extra", "does not match"),
        (LINE + " 1e3", "does not match"),
        (LINE.replace(" 200 ", " 20 "), "does not match"),
        (LINE.replace(" 512 ", " " + "9" * 30 + " "), "does not match"),
        (LINE.replace("01/Dec/2026", "01/Foo/2026"), "invalid $time_local"),
        (LINE.replace(" 200 ", " 099 "), "status is not an HTTP status code"),
        (LINE.replace(" 200 ", " 700 "), "status is not an HTTP status code"),
    ],
)
def test_malformed_lines_are_rejected(line: str, reason: str):
    result = parse_line(line)

    assert isinstance(result, ParseRejected)
    assert result.reason.startswith(reason)
