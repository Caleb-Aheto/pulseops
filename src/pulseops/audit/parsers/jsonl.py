"""JSON Lines parser: one JSON object per line (ARCHITECTURE §12.2).

Required: ``ts`` | ``timestamp`` | ``time`` (ISO-8601, naive → UTC) and ``status`` (int).
Optional: ``method``, ``path`` | ``url`` (query stripped), ``latency_ms`` | ``duration_ms`` |
``request_time`` (seconds → ms), ``client_ip`` | ``remote_addr`` and ``bytes``. When several
aliases are present, the first one in that order wins. A present but malformed field rejects
the whole line.
"""

import json
import math
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from pulseops.audit.records import (
    LogRecord,
    ParseRejected,
    ParseResult,
    is_valid_status,
    seconds_to_ms,
    strip_query,
    to_utc,
)

TIMESTAMP_KEYS = ("ts", "timestamp", "time")
PATH_KEYS = ("path", "url")
MILLISECOND_KEYS = ("latency_ms", "duration_ms")
SECONDS_KEY = "request_time"
CLIENT_KEYS = ("client_ip", "remote_addr")


class _FieldError(Exception):
    """Internal: a field is present but malformed. Converted to ``ParseRejected``."""


def _first(obj: Mapping[str, Any], keys: tuple[str, ...]) -> tuple[str, Any] | None:
    for key in keys:
        if key in obj and obj[key] is not None:
            return key, obj[key]
    return None


def _is_number(value: object) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and math.isfinite(value)


def _timestamp(obj: Mapping[str, Any]) -> datetime:
    found = _first(obj, TIMESTAMP_KEYS)
    if found is None:
        raise _FieldError("missing timestamp")
    key, value = found
    if not isinstance(value, str):
        raise _FieldError(f"{key} is not an ISO-8601 string")
    try:
        return to_utc(datetime.fromisoformat(value))
    except (ValueError, OverflowError):
        raise _FieldError(f"{key} is not an ISO-8601 string") from None


def _status(obj: Mapping[str, Any]) -> int:
    value = obj.get("status")
    if value is None:
        raise _FieldError("missing status")
    if not isinstance(value, int) or isinstance(value, bool) or not is_valid_status(value):
        raise _FieldError("status is not an HTTP status code")
    return value


def _optional_str(obj: Mapping[str, Any], keys: tuple[str, ...]) -> str | None:
    found = _first(obj, keys)
    if found is None:
        return None
    key, value = found
    if not isinstance(value, str) or not value:
        raise _FieldError(f"{key} is not a non-empty string")
    return value


def _path(obj: Mapping[str, Any]) -> str | None:
    target = _optional_str(obj, PATH_KEYS)
    if target is None:
        return None
    try:
        return strip_query(target)
    except ValueError:
        raise _FieldError("path is not a valid URL") from None


def _latency_ms(obj: Mapping[str, Any]) -> float | None:
    found = _first(obj, (*MILLISECOND_KEYS, SECONDS_KEY))
    if found is None:
        return None
    key, value = found
    if not _is_number(value) or value < 0:
        raise _FieldError(f"{key} is not a non-negative number")
    if key == SECONDS_KEY:
        return seconds_to_ms(value)
    return float(value)


def _bytes_sent(obj: Mapping[str, Any]) -> int | None:
    value = obj.get("bytes")
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise _FieldError("bytes is not a non-negative integer")
    return value


def parse_line(line: str) -> ParseResult:
    """Parse one non-blank JSON Lines line into a ``LogRecord`` or a ``ParseRejected``."""
    try:
        obj = json.loads(line)
    except (ValueError, RecursionError):
        # JSONDecodeError is a ValueError, as is an integer over the digit limit; a 16 KiB
        # line can also nest deeply enough to exhaust the recursion limit.
        return ParseRejected("invalid JSON")
    if not isinstance(obj, dict):
        return ParseRejected("not a JSON object")
    try:
        method = _optional_str(obj, ("method",))
        return LogRecord(
            ts=_timestamp(obj),
            status=_status(obj),
            method=method.upper() if method is not None else None,
            path=_path(obj),
            latency_ms=_latency_ms(obj),
            client=_optional_str(obj, CLIENT_KEYS),
            bytes_sent=_bytes_sent(obj),
        )
    except _FieldError as exc:
        return ParseRejected(str(exc))
