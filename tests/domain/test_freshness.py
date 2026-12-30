"""Pure freshness rules: the worker's heartbeat and overdue checks (ARCHITECTURE §8.7, ADR-16)."""

from datetime import UTC, datetime, timedelta

import pytest

from pulseops.domain.enums import WorkerState
from pulseops.domain.freshness import (
    WORKER_STALE_AFTER,
    is_overdue,
    overdue_after,
    worker_state,
)

NOW = datetime(2026, 1, 1, 12, tzinfo=UTC)
TICK = timedelta(microseconds=1)


@pytest.mark.parametrize(
    ("last_seen_at", "expected"),
    [
        (None, WorkerState.NEVER),
        (NOW, WorkerState.OK),
        (NOW - timedelta(seconds=60), WorkerState.OK),
        (NOW - timedelta(seconds=60) - TICK, WorkerState.STALE),
        # A small clock difference between hosts is fine; a large one proves nothing.
        (NOW + timedelta(seconds=60), WorkerState.OK),
        (NOW + timedelta(seconds=60) + TICK, WorkerState.STALE),
    ],
)
def test_worker_state_is_ok_up_to_sixty_seconds_either_way(
    last_seen_at: datetime | None, expected: WorkerState
):
    assert timedelta(seconds=60) == WORKER_STALE_AFTER
    assert worker_state(last_seen_at, NOW) is expected


@pytest.mark.parametrize(
    ("interval", "timeout", "seconds"),
    [
        (60, 10.0, 160),  # 60 + 4 attempts of 10 s + 60
        (3600, 10.0, 3700),
        (30, 10.0, 120),  # a probe never outlasts its interval (§7.1)
        (10, 2.5, 80),
    ],
)
def test_the_allowance_is_an_interval_a_full_probe_and_a_minute(
    interval: int, timeout: float, seconds: int
):
    assert overdue_after(interval, timeout) == timedelta(seconds=seconds)


@pytest.mark.parametrize(
    ("enabled", "age", "expected"),
    [
        (True, timedelta(0), False),  # just created, edited, resumed or checked
        (True, timedelta(seconds=160), False),
        (True, timedelta(seconds=160) + TICK, True),
        (True, -timedelta(hours=1), False),
        (False, timedelta(days=30), False),  # paused: nothing is due
    ],
)
def test_only_an_enabled_monitor_past_its_allowance_is_overdue(
    enabled: bool, age: timedelta, expected: bool
):
    overdue = is_overdue(
        enabled=enabled, updated_at=NOW - age, interval_seconds=60, timeout_seconds=10.0, now=NOW
    )

    assert overdue is expected
