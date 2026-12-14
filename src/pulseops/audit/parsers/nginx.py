"""Parser for the nginx ``combined`` log format (ARCHITECTURE §12.2).

``$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent
"$http_referer" "$http_user_agent"``, optionally followed by ``$request_time`` (seconds → ms).

A ``$request`` that is not ``METHOD TARGET [PROTOCOL]`` (nginx logs ``"-"`` or raw bytes for
malformed requests) keeps the line, with no method or path.
"""

import re
from datetime import datetime, timedelta, timezone

from pulseops.audit.records import (
    LogRecord,
    ParseRejected,
    ParseResult,
    is_valid_status,
    seconds_to_ms,
    strip_query,
    to_utc,
)


def _quoted(name: str) -> str:
    """A double-quoted field; nginx escapes ``"`` inside it, so accept ``\\"`` too."""
    return rf'"(?P<{name}>(?:[^"\\]|\\.)*)"'


# Digit counts are bounded so that int()/float() never meet an absurd value.
_LINE = re.compile(
    r"(?P<addr>\S+) - (?P<user>\S+) \[(?P<time>[^\]]+)\] "
    rf"{_quoted('request')} (?P<status>\d{{3}}) (?P<bytes>\d{{1,18}}|-) "
    rf"{_quoted('referer')} {_quoted('user_agent')}"
    r"(?: (?P<request_time>\d{1,9}(?:\.\d{1,9})?|-))?\s*"
)
_TIME_LOCAL = re.compile(
    r"(?P<day>\d{2})/(?P<month>[A-Za-z]{3})/(?P<year>\d{4}):"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2}) (?P<sign>[+-])(?P<oh>\d{2})(?P<om>\d{2})"
)
# Locale-independent month names; ``%b`` in strptime depends on the process locale.
_MONTHS = {
    name: number
    for number, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
        start=1,
    )
}


def parse_time_local(value: str) -> datetime | None:
    """Parse ``$time_local`` (``10/Oct/2000:13:55:36 -0700``) into UTC; ``None`` if malformed."""
    match = _TIME_LOCAL.fullmatch(value)
    if match is None:
        return None
    month = _MONTHS.get(match["month"].capitalize())
    if month is None:
        return None
    offset = timedelta(hours=int(match["oh"]), minutes=int(match["om"]))
    try:
        tz = timezone(-offset if match["sign"] == "-" else offset)
        local = datetime(
            int(match["year"]),
            month,
            int(match["day"]),
            int(match["hour"]),
            int(match["minute"]),
            int(match["second"]),
            tzinfo=tz,
        )
        return to_utc(local)
    except (ValueError, OverflowError):
        return None


def _method_and_path(request: str) -> tuple[str | None, str | None]:
    parts = request.split(" ")
    if len(parts) not in {2, 3} or not parts[0].isalpha() or not parts[1]:
        return None, None
    try:
        return parts[0].upper(), strip_query(parts[1])
    except ValueError:
        return parts[0].upper(), None


def parse_line(line: str) -> ParseResult:
    """Parse one non-blank nginx ``combined`` line into a ``LogRecord`` or a ``ParseRejected``."""
    match = _LINE.fullmatch(line)
    if match is None:
        return ParseRejected("does not match the nginx combined format")
    ts = parse_time_local(match["time"])
    if ts is None:
        return ParseRejected("invalid $time_local")
    status = int(match["status"])
    if not is_valid_status(status):
        return ParseRejected("status is not an HTTP status code")
    method, path = _method_and_path(match["request"])
    addr = match["addr"]
    raw_bytes = match["bytes"]
    raw_time = match["request_time"]
    return LogRecord(
        ts=ts,
        status=status,
        method=method,
        path=path,
        latency_ms=seconds_to_ms(float(raw_time)) if raw_time not in {None, "-"} else None,
        client=addr if addr != "-" else None,
        bytes_sent=int(raw_bytes) if raw_bytes != "-" else None,
    )
