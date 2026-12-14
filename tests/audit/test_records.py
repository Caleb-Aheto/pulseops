from datetime import UTC, datetime, timedelta, timezone

import pytest

from pulseops.audit.records import (
    LogRecord,
    is_valid_status,
    seconds_to_ms,
    strip_query,
    to_utc,
)


def test_log_record_requires_a_utc_timestamp():
    LogRecord(ts=datetime(2026, 12, 1, tzinfo=UTC), status=200)

    with pytest.raises(ValueError, match="timezone-aware UTC"):
        LogRecord(ts=datetime(2026, 12, 1), status=200)  # noqa: DTZ001 - the naive value is the point
    with pytest.raises(ValueError, match="timezone-aware UTC"):
        LogRecord(ts=datetime(2026, 12, 1, tzinfo=timezone(timedelta(hours=1))), status=200)


def test_to_utc_treats_naive_as_utc_and_converts_offsets():
    naive = datetime(2026, 12, 1, 10, 0)  # noqa: DTZ001 - the naive value is the point
    plus_one = datetime(2026, 12, 1, 10, 0, tzinfo=timezone(timedelta(hours=1)))

    assert to_utc(naive) == datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    assert to_utc(naive).tzinfo is UTC
    assert to_utc(plus_one) == datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
    assert to_utc(plus_one).tzinfo is UTC


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("/a/b", "/a/b"),
        ("/a/b?x=1&y=2", "/a/b"),
        ("/a/b#frag", "/a/b"),
        ("https://example.test/a/b?x=1", "/a/b"),
        ("https://example.test", "/"),
        ("?only=query", "/"),
    ],
)
def test_strip_query_keeps_only_the_path(target: str, expected: str):
    assert strip_query(target) == expected


def test_seconds_to_ms_rounds_to_three_decimals():
    assert seconds_to_ms(0.123) == 123.0
    assert seconds_to_ms(1.5) == 1500.0
    assert seconds_to_ms(0.0001234) == 0.123


@pytest.mark.parametrize(("status", "valid"), [(99, False), (100, True), (599, True), (600, False)])
def test_is_valid_status_accepts_100_to_599(status: int, valid: bool):
    assert is_valid_status(status) is valid
