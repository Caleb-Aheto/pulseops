"""Shared fixtures: a frozen clock and per-test isolation of settings and logging."""

import logging
import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest

from pulseops.core.config import get_settings

FROZEN_START = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)

# Variables a CI job may set for the test harness itself; they are not `Settings` fields.
_HARNESS_VARIABLES = frozenset({"PULSEOPS_TEST_DATABASE_URL"})


class FrozenClock:
    """A ``Clock`` that only moves when a test calls :meth:`advance`."""

    def __init__(self, start: datetime = FROZEN_START) -> None:
        if start.utcoffset() != timedelta(0):
            msg = "FrozenClock needs an aware UTC start time"
            raise ValueError(msg)
        self._now = start.astimezone(UTC)

    def now(self) -> datetime:
        """Return the frozen instant (aware UTC)."""
        return self._now

    def advance(self, seconds: float) -> datetime:
        """Move the clock forward by ``seconds`` and return the new instant."""
        self._now += timedelta(seconds=seconds)
        return self._now


@pytest.fixture
def frozen_clock() -> FrozenClock:
    """A clock frozen at ``FROZEN_START``."""
    return FrozenClock()


@pytest.fixture(autouse=True)
def _isolate_settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Hide the developer's ``PULSEOPS_*`` variables and reset the settings cache."""
    for name in os.environ:
        if name.upper().startswith("PULSEOPS_") and name.upper() not in _HARNESS_VARIABLES:
            monkeypatch.delenv(name)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _restore_root_logging() -> Iterator[None]:
    """Undo any ``configure_logging`` call a test (or a CLI invocation) made."""
    root = logging.getLogger()
    handlers, level = list(root.handlers), root.level
    yield
    for handler in [h for h in root.handlers if h not in handlers]:
        root.removeHandler(handler)
        handler.close()
    root.setLevel(level)
