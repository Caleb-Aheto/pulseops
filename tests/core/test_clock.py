"""Tests for ``pulseops.core.clock`` and the ``FrozenClock`` test double (ARCHITECTURE §6.3)."""

from datetime import UTC, datetime, timedelta, timezone

import pytest
from tests.conftest import FROZEN_START, FrozenClock

from pulseops.core.clock import Clock, SystemClock, utcnow


def _assert_aware_utc(moment: datetime) -> None:
    assert moment.tzinfo is not None
    assert moment.utcoffset() == timedelta(0)


def test_system_clock_returns_aware_utc():
    before = datetime.now(UTC)

    now = SystemClock().now()

    _assert_aware_utc(now)
    assert before <= now <= datetime.now(UTC)


def test_utcnow_returns_aware_utc():
    _assert_aware_utc(utcnow())


def test_frozen_clock_now_is_aware_utc_and_does_not_move(frozen_clock: FrozenClock):
    first = frozen_clock.now()

    _assert_aware_utc(first)
    assert first == FROZEN_START
    assert frozen_clock.now() == first


def test_frozen_clock_advance_moves_time_forward(frozen_clock: FrozenClock):
    returned = frozen_clock.advance(90)

    assert returned == FROZEN_START + timedelta(seconds=90)
    assert frozen_clock.now() == returned
    frozen_clock.advance(0.5)
    assert frozen_clock.now() == FROZEN_START + timedelta(seconds=90.5)
    _assert_aware_utc(frozen_clock.now())


def test_frozen_clock_satisfies_the_clock_protocol(frozen_clock: FrozenClock):
    clock: Clock = frozen_clock

    assert clock.now() == FROZEN_START


def test_frozen_clock_normalises_other_utc_offsets_to_utc():
    clock = FrozenClock(datetime(2026, 1, 1, 12, tzinfo=timezone(timedelta(0), "Z")))

    assert clock.now().tzinfo is UTC


@pytest.mark.parametrize(
    "start",
    [datetime(2026, 1, 1), datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=1)))],  # noqa: DTZ001 - the naive start is the input under test
    ids=["naive", "non-utc"],
)
def test_frozen_clock_rejects_a_start_that_is_not_aware_utc(start: datetime):
    with pytest.raises(ValueError, match="aware UTC"):
        FrozenClock(start)
