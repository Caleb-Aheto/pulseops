"""Pure telemetry math: percentiles, uptime and window overlap (ARCHITECTURE §8.5)."""

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Final

from pulseops.domain.enums import UptimeWindow

WINDOW_DURATIONS: Final[Mapping[UptimeWindow, timedelta]] = MappingProxyType(
    {
        UptimeWindow.ONE_HOUR: timedelta(hours=1),
        UptimeWindow.ONE_DAY: timedelta(days=1),
        UptimeWindow.SEVEN_DAYS: timedelta(days=7),
        UptimeWindow.THIRTY_DAYS: timedelta(days=30),
    }
)

UPTIME_DECIMALS: Final = 3
# The largest 3 dp value below 100: what uptime reads at most once a probe has failed.
MAX_IMPERFECT_UPTIME_PCT: Final = 99.999


@dataclass(frozen=True, slots=True)
class Interval:
    """A closed time span ``[start, end]``; ``end`` may not precede ``start``."""

    start: datetime
    end: datetime

    def __post_init__(self) -> None:
        if self.end < self.start:
            msg = f"interval ends ({self.end}) before it starts ({self.start})"
            raise ValueError(msg)


def percentile[T: (int, float)](values: Sequence[T], p: float) -> T | None:
    """Nearest-rank ``p``-th percentile (0 ≤ p ≤ 100) of ``values``; ``None`` when empty.

    The result is always one of ``values``: the element at rank ``ceil(p / 100 * n)`` of the
    sorted values, where ``p = 0`` selects the minimum.
    """
    if not 0 <= p <= 100:
        msg = f"percentile must be between 0 and 100, got {p}"
        raise ValueError(msg)
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(p * len(ordered) / 100))
    return ordered[rank - 1]


def uptime_pct(success: int, total: int) -> float | None:
    """``100 * success / total`` rounded to 3 dp; ``None`` when there were no probes.

    ``100.0`` means that every probe succeeded: after any failure the result stops at
    ``MAX_IMPERFECT_UPTIME_PCT``, however close to 100 it would round (ARCHITECTURE §8.5).
    """
    if not 0 <= success <= total:
        msg = f"need 0 <= success <= total, got success={success}, total={total}"
        raise ValueError(msg)
    if total == 0:
        return None
    pct = round(100 * success / total, UPTIME_DECIMALS)
    return pct if success == total else min(pct, MAX_IMPERFECT_UPTIME_PCT)


def overlap_seconds(interval: Interval, window: Interval) -> float:
    """Seconds of ``interval`` that fall inside ``window``; ``0.0`` when they are disjoint."""
    start = max(interval.start, window.start)
    end = min(interval.end, window.end)
    return max(0.0, (end - start).total_seconds())
