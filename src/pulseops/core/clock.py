"""The only module allowed to read the wall clock."""

from datetime import UTC, datetime
from typing import Protocol


class Clock(Protocol):
    def now(self) -> datetime: ...


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(UTC)


def utcnow() -> datetime:
    """Aware UTC now. Used for ORM column defaults; services receive a Clock."""
    return datetime.now(UTC)
