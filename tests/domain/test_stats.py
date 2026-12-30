"""Tests for the pure telemetry math in ``pulseops.domain.stats`` (ARCHITECTURE §8.5)."""

import itertools
import random
from datetime import UTC, datetime, timedelta

import pytest

from pulseops.domain.enums import UptimeWindow
from pulseops.domain.stats import (
    WINDOW_DURATIONS,
    Interval,
    overlap_seconds,
    percentile,
    uptime_pct,
)

T0 = datetime(2026, 1, 1, tzinfo=UTC)

# Property-style checks over seeded random samples: reproducible, no extra dependency.
_RNG_SEED = 20260101
_SAMPLES = 200


def _samples() -> list[list[int]]:
    rng = random.Random(_RNG_SEED)
    return [[rng.randint(0, 5_000) for _ in range(rng.randint(1, 60))] for _ in range(_SAMPLES)]


def _at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


# --- percentile ---------------------------------------------------------------------------


@pytest.mark.parametrize("p", [0, 50, 95, 99, 100])
def test_percentile_of_empty_input_is_none(p: float):
    assert percentile([], p) is None


@pytest.mark.parametrize(
    ("values", "p", "expected"),
    [
        # The nearest-rank textbook example: [15, 20, 35, 40, 50].
        ([15, 20, 35, 40, 50], 5, 15),
        ([15, 20, 35, 40, 50], 30, 20),
        ([15, 20, 35, 40, 50], 40, 20),
        ([15, 20, 35, 40, 50], 50, 35),
        ([15, 20, 35, 40, 50], 100, 50),
        ([3, 6, 7, 8, 8, 10, 13, 15, 16, 20], 25, 7),
        ([3, 6, 7, 8, 8, 10, 13, 15, 16, 20], 50, 8),
        ([3, 6, 7, 8, 8, 10, 13, 15, 16, 20], 75, 15),
        # Input order does not matter.
        ([20, 3, 16, 8, 15, 6, 13, 8, 10, 7], 75, 15),
        ([42], 0, 42),
        ([42], 99, 42),
        ([1.5, 0.5, 2.5], 50, 1.5),
    ],
)
def test_percentile_fixed_examples(values: list[float], p: float, expected: float):
    assert percentile(values, p) == expected


def test_percentile_at_p95_of_twenty_values_is_the_nineteenth():
    # ceil(0.95 * 20) = 19: guards against float error such as 0.95 * 20 = 19.000000000000004.
    assert percentile(list(range(1, 21)), 95) == 19


def test_percentile_zero_is_the_minimum_and_hundred_the_maximum():
    for values in _samples():
        assert percentile(values, 0) == min(values)
        assert percentile(values, 100) == max(values)


def test_percentile_is_bounded_by_min_and_max_and_is_one_of_the_values():
    rng = random.Random(_RNG_SEED + 1)
    for values in _samples():
        p = rng.uniform(0, 100)
        result = percentile(values, p)
        assert result is not None
        assert min(values) <= result <= max(values)
        assert result in values


def test_percentile_is_monotonic_in_p():
    grid = [i / 4 for i in range(401)]  # 0, 0.25, ..., 100
    for values in _samples():
        results = [percentile(values, p) for p in grid]
        assert all(
            a is not None and b is not None and a <= b for a, b in itertools.pairwise(results)
        )


def test_percentile_does_not_mutate_its_input():
    values = [5, 1, 4]

    percentile(values, 50)

    assert values == [5, 1, 4]


@pytest.mark.parametrize("p", [-0.1, 100.1, -50, 150])
def test_percentile_outside_0_to_100_is_rejected(p: float):
    with pytest.raises(ValueError, match="between 0 and 100"):
        percentile([1, 2, 3], p)


# --- uptime_pct ---------------------------------------------------------------------------


def test_uptime_pct_is_none_for_zero_probes():
    assert uptime_pct(0, 0) is None


@pytest.mark.parametrize(
    ("success", "total", "expected"),
    [
        (1, 1, 100.0),
        (0, 5, 0.0),
        (1, 2, 50.0),
        (2, 3, 66.667),
        (1, 3, 33.333),
        (99_999, 100_000, 99.999),
        (1_439, 1_440, 99.931),
        (1, 7, 14.286),
    ],
)
def test_uptime_pct_rounds_to_3_decimal_places(success: int, total: int, expected: float):
    assert uptime_pct(success, total) == expected


@pytest.mark.parametrize(
    ("success", "total", "expected"),
    [
        (259_199, 259_200, 99.999),  # one failure in 30 days of 10 s probes: 99.9996...
        (999_999_999, 1_000_000_000, 99.999),
        (259_200, 259_200, 100.0),  # only a perfect window is 100
        (259_190, 259_200, 99.996),  # below the cap, plain rounding still applies
    ],
)
def test_uptime_pct_is_100_only_when_every_probe_succeeded(
    success: int, total: int, expected: float
):
    assert uptime_pct(success, total) == expected


@pytest.mark.parametrize(("success", "total"), [(-1, 3), (4, 3), (1, 0)])
def test_uptime_pct_rejects_impossible_counts(success: int, total: int):
    with pytest.raises(ValueError, match="success <= total"):
        uptime_pct(success, total)


# --- Interval and overlap_seconds ---------------------------------------------------------


def test_interval_rejects_an_end_before_its_start():
    with pytest.raises(ValueError, match="before it starts"):
        Interval(_at(10), _at(5))


def test_interval_may_be_empty():
    assert Interval(_at(5), _at(5)).start == _at(5)


WINDOW = Interval(_at(100), _at(200))


@pytest.mark.parametrize(
    ("interval", "expected"),
    [
        (Interval(_at(120), _at(150)), 30.0),  # fully inside
        (Interval(_at(50), _at(130)), 30.0),  # starts before the window
        (Interval(_at(180), _at(260)), 20.0),  # ends after the window
        (Interval(_at(0), _at(300)), 100.0),  # covers the whole window
        (Interval(_at(0), _at(100)), 0.0),  # ends where the window starts
        (Interval(_at(200), _at(250)), 0.0),  # starts where the window ends
        (Interval(_at(0), _at(50)), 0.0),  # entirely before
        (Interval(_at(250), _at(300)), 0.0),  # entirely after
        (Interval(_at(150), _at(150)), 0.0),  # empty
        (Interval(_at(100.25), _at(100.75)), 0.5),  # sub-second precision
    ],
)
def test_overlap_seconds_clips_to_the_window(interval: Interval, expected: float):
    assert overlap_seconds(interval, WINDOW) == expected


def test_overlap_seconds_is_symmetric_and_bounded():
    rng = random.Random(_RNG_SEED + 2)
    for _ in range(_SAMPLES):
        a_start, b_start = rng.uniform(0, 1_000), rng.uniform(0, 1_000)
        a = Interval(_at(a_start), _at(a_start + rng.uniform(0, 500)))
        b = Interval(_at(b_start), _at(b_start + rng.uniform(0, 500)))
        overlap = overlap_seconds(a, b)
        assert overlap == overlap_seconds(b, a)
        assert (
            0
            <= overlap
            <= min((a.end - a.start).total_seconds(), (b.end - b.start).total_seconds())
        )


# --- windows ------------------------------------------------------------------------------


def test_every_window_has_a_duration():
    assert {window: WINDOW_DURATIONS[window] for window in UptimeWindow} == {
        UptimeWindow.ONE_HOUR: timedelta(hours=1),
        UptimeWindow.ONE_DAY: timedelta(hours=24),
        UptimeWindow.SEVEN_DAYS: timedelta(days=7),
        UptimeWindow.THIRTY_DAYS: timedelta(days=30),
    }
    assert [window.value for window in UptimeWindow] == ["1h", "24h", "7d", "30d"]
