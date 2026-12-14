import hashlib
import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from pulseops.audit.engine import MAX_LINE_BYTES, AuditOutcome, run
from pulseops.core.errors import DomainValidationError
from pulseops.domain.enums import LogFormat, Severity

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "logs"
GOLDEN_CASES = [
    pytest.param("nginx_combined.log", LogFormat.NGINX_COMBINED, "nginx_combined.golden.json"),
    pytest.param("app.jsonl", LogFormat.JSONL, "app.golden.json"),
]


def _jsonl(status: int = 200, ts: str = "2026-12-01T10:00:00Z") -> bytes:
    return json.dumps({"ts": ts, "status": status}).encode()


def _run(
    data: bytes | list[bytes],
    fmt: LogFormat = LogFormat.JSONL,
    *,
    top_n: int = 10,
    max_reject_ratio: float = 0.2,
) -> AuditOutcome:
    chunks = [data] if isinstance(data, bytes) else data
    return run(chunks, fmt, top_n=top_n, max_reject_ratio=max_reject_ratio)


def _chunked(data: bytes, size: int) -> Iterator[bytes]:
    for start in range(0, len(data), size):
        yield data[start : start + size]


def _report(outcome: AuditOutcome) -> str:
    """The golden serialization: ``summary`` + ``findings``, keys sorted, 2-space indent."""
    report: dict[str, Any] = {"summary": outcome.summary, "findings": outcome.findings}
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


# --------------------------------------------------------------------------- golden


@pytest.mark.parametrize(("source", "fmt", "golden"), GOLDEN_CASES)
def test_fixture_matches_its_golden_report(source: str, fmt: LogFormat, golden: str):
    outcome = _run((FIXTURES / source).read_bytes(), fmt)

    assert _report(outcome) == (FIXTURES / golden).read_text(encoding="utf-8")


@pytest.mark.parametrize(("source", "fmt", "golden"), GOLDEN_CASES)
def test_running_twice_gives_byte_identical_json(source: str, fmt: LogFormat, golden: str):
    data = (FIXTURES / source).read_bytes()

    first = _report(_run(data, fmt)).encode()
    second = _report(_run(data, fmt)).encode()

    assert first == second
    assert first == (FIXTURES / golden).read_bytes()


@pytest.mark.parametrize(("source", "fmt", "golden"), GOLDEN_CASES)
def test_outcome_does_not_depend_on_chunk_boundaries(source: str, fmt: LogFormat, golden: str):
    data = (FIXTURES / source).read_bytes()
    whole = _run(data, fmt)

    for size in (1, 7, 64 * 1024):
        assert _run(list(_chunked(data, size)), fmt) == whole


def test_golden_fixtures_exercise_every_parse_outcome():
    nginx = _run((FIXTURES / "nginx_combined.log").read_bytes(), LogFormat.NGINX_COMBINED)
    app = _run((FIXTURES / "app.jsonl").read_bytes(), LogFormat.JSONL)

    for outcome in (nginx, app):
        assert outcome.lines_parsed > 100
        assert outcome.lines_blank == 1
        assert outcome.lines_rejected >= 2
        assert not outcome.rejected
    assert nginx.max_severity is Severity.WARNING
    assert app.max_severity is Severity.CRITICAL


# --------------------------------------------------------------------------- source stats


def test_computes_sha256_and_byte_count_over_the_raw_stream():
    data = b"\xef\xbb\xbf" + _jsonl() + b"\r\n\n" + _jsonl(500)

    outcome = _run(list(_chunked(data, 5)))

    assert outcome.source_sha256 == hashlib.sha256(data).hexdigest()
    assert outcome.source_bytes == len(data)


def test_empty_stream():
    outcome = _run([])

    assert outcome.source_sha256 == hashlib.sha256(b"").hexdigest()
    assert (outcome.source_bytes, outcome.lines_total, outcome.lines_rejected) == (0, 0, 0)
    assert outcome.summary["requests"] == 0
    assert outcome.findings == []
    assert outcome.max_severity is Severity.NONE
    assert (outcome.window_start, outcome.window_end) == (None, None)
    assert not outcome.rejected
    assert outcome.reject_ratio == 0.0


# --------------------------------------------------------------------------- line counting


def test_counts_parsed_blank_and_rejected_lines():
    data = b"\n".join([_jsonl(), b"", b"   \t", _jsonl(503), b"{garbage", _jsonl()]) + b"\n"

    outcome = _run(data, max_reject_ratio=1.0)

    assert outcome.lines_total == 6
    assert outcome.lines_parsed == 3
    assert outcome.lines_blank == 2
    assert outcome.lines_rejected == 1
    assert outcome.summary["requests"] == 3


def test_crlf_endings_and_a_final_line_without_newline_are_handled():
    data = _jsonl() + b"\r\n" + _jsonl(404) + b"\r\n" + _jsonl(500)

    outcome = _run(data)

    assert (outcome.lines_total, outcome.lines_parsed) == (3, 3)


def test_a_trailing_newline_does_not_add_a_line():
    assert _run(_jsonl() + b"\n").lines_total == 1


def test_leading_bom_is_stripped_from_the_first_line_only():
    data = b"\xef\xbb\xbf" + _jsonl() + b"\n\xef\xbb\xbf" + _jsonl()

    outcome = _run(data, max_reject_ratio=1.0)

    assert (outcome.lines_parsed, outcome.lines_rejected) == (1, 1)


def test_invalid_utf8_is_replaced_not_raised():
    data = b'{"ts": "2026-12-01T10:00:00Z", "status": 200, "path": "/caf\xe9"}\n'

    outcome = _run(data)

    assert outcome.lines_parsed == 1
    assert outcome.summary["top_paths"] == [{"path": "/caf�", "count": 1}]


def _padded_line(length: int) -> bytes:
    """A valid JSON Lines record padded with spaces to exactly ``length`` bytes."""
    line = _jsonl()
    return line[:-1] + b" " * (length - len(line)) + b"}"


@pytest.mark.parametrize("chunk_size", [100, 4096, 64 * 1024])
@pytest.mark.parametrize("ending", [b"\n", b"\r\n"])
def test_line_of_exactly_16_kib_is_accepted(chunk_size: int, ending: bytes):
    data = _padded_line(MAX_LINE_BYTES) + ending + _jsonl()

    outcome = _run(list(_chunked(data, chunk_size)))

    assert (outcome.lines_total, outcome.lines_parsed, outcome.lines_rejected) == (2, 2, 0)


@pytest.mark.parametrize("chunk_size", [100, 4096, 64 * 1024])
@pytest.mark.parametrize("ending", [b"\n", b"\r\n", b""])
def test_line_over_16_kib_is_rejected(chunk_size: int, ending: bytes):
    data = _jsonl() + b"\n" + _padded_line(MAX_LINE_BYTES + 1) + ending

    outcome = _run(list(_chunked(data, chunk_size)), max_reject_ratio=1.0)

    assert (outcome.lines_total, outcome.lines_parsed, outcome.lines_rejected) == (2, 1, 1)


def test_very_long_line_is_dropped_while_streaming():
    data = _jsonl() + b"\n" + b"x" * (10 * MAX_LINE_BYTES) + b"\n" + _jsonl()

    outcome = _run(list(_chunked(data, 1000)), max_reject_ratio=1.0)

    assert (outcome.lines_total, outcome.lines_parsed, outcome.lines_rejected) == (3, 2, 1)


# --------------------------------------------------------------------------- reject ratio


def test_reject_ratio_overflow_is_reported_without_raising():
    data = b"\n".join([_jsonl(), b"bad", b"bad", b"bad"])

    outcome = _run(data, max_reject_ratio=0.2)

    assert outcome.rejected is True
    assert outcome.reject_ratio == 0.75
    assert outcome.lines_parsed == 1
    assert outcome.summary["requests"] == 1
    assert "AUD007" not in {f["rule_id"] for f in outcome.findings}


def test_reject_ratio_exactly_at_the_limit_is_not_rejected():
    data = b"\n".join([_jsonl()] * 4 + [b"bad"])

    outcome = _run(data, max_reject_ratio=0.2)

    assert outcome.rejected is False
    assert [f["rule_id"] for f in outcome.findings] == ["AUD007"]
    assert outcome.max_severity is Severity.INFO


def test_zero_reject_ratio_rejects_any_bad_line():
    assert _run(_jsonl() + b"\nbad", max_reject_ratio=0.0).rejected is True
    assert _run(_jsonl(), max_reject_ratio=0.0).rejected is False


# --------------------------------------------------------------------------- outcome fields


def test_outcome_carries_window_and_format():
    data = _jsonl(ts="2026-12-01T10:05:00Z") + b"\n" + _jsonl(ts="2026-12-01T10:00:00+01:00")

    outcome = _run(data)

    assert outcome.log_format is LogFormat.JSONL
    assert outcome.window_start == datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
    assert outcome.window_end == datetime(2026, 12, 1, 10, 5, tzinfo=UTC)


def test_top_n_limits_the_summary_lists():
    lines = [
        json.dumps({"ts": "2026-12-01T10:00:00Z", "status": 200, "path": f"/p{i}"}).encode()
        for i in range(5)
    ]

    outcome = _run(b"\n".join(lines), top_n=2)

    assert [item["path"] for item in outcome.summary["top_paths"]] == ["/p0", "/p1"]


def test_a_log_spanning_more_than_seven_days_raises_domain_validation_error():
    data = _jsonl(ts="2026-12-01T00:00:00Z") + b"\n" + _jsonl(ts="2026-12-08T00:00:00Z")

    with pytest.raises(DomainValidationError):
        _run(data)


@pytest.mark.parametrize(
    ("top_n", "max_reject_ratio", "message"),
    [
        (0, 0.2, "top_n"),
        (10, -0.1, "max_reject_ratio"),
        (10, 1.5, "max_reject_ratio"),
    ],
)
def test_invalid_arguments_are_rejected(top_n: int, max_reject_ratio: float, message: str):
    with pytest.raises(ValueError, match=message):
        _run(_jsonl(), top_n=top_n, max_reject_ratio=max_reject_ratio)


def test_nginx_format_is_dispatched_to_the_nginx_parser():
    line = b'10.0.0.1 - - [01/Dec/2026:10:00:00 +0000] "GET /x HTTP/1.1" 200 5 "-" "-" 0.5'

    outcome = _run(line, LogFormat.NGINX_COMBINED)

    assert outcome.lines_parsed == 1
    assert outcome.summary["latency_ms"] == {"p50": 500.0, "p95": 500.0, "p99": 500.0, "max": 500.0}
