"""Pure freshness rules: is the worker alive, is a monitor's check late (ARCHITECTURE §8.7)."""

from datetime import datetime, timedelta
from typing import Final

from pulseops.domain.enums import WorkerState

# Four missed 15 s heartbeats.
WORKER_STALE_AFTER: Final = timedelta(seconds=60)
# Covers the reconcile cycle (15 s by default), the random first-run delay (at most 30 s), the
# trigger jitter (at most 5 s) and retry backoff (§8.4).
OVERDUE_SLACK: Final = timedelta(seconds=60)
# One attempt plus at most three retries (PULSEOPS_PROBE_RETRIES), each up to the timeout.
MAX_PROBE_ATTEMPTS: Final = 4


def worker_state(last_seen_at: datetime | None, now: datetime) -> WorkerState:
    """The worker's state from its latest heartbeat; ``None`` means it never reported.

    A heartbeat further than the limit in the *future* is stale too: a worker clock that runs
    ahead must not keep a dead worker looking alive.
    """
    if last_seen_at is None:
        return WorkerState.NEVER
    return WorkerState.OK if abs(now - last_seen_at) <= WORKER_STALE_AFTER else WorkerState.STALE


def overdue_after(interval_seconds: int, timeout_seconds: float) -> timedelta:
    """How long after its row last changed a healthy monitor has certainly been checked again.

    One interval, plus the longest a probe with retries can take (never more than the interval,
    §7.1), plus :data:`OVERDUE_SLACK`.
    """
    probe_seconds = min(interval_seconds, MAX_PROBE_ATTEMPTS * timeout_seconds)
    return timedelta(seconds=interval_seconds + probe_seconds) + OVERDUE_SLACK


def is_overdue(
    *,
    enabled: bool,
    updated_at: datetime,
    interval_seconds: int,
    timeout_seconds: float,
    now: datetime,
) -> bool:
    """Whether an enabled monitor's scheduled check is late; a paused monitor never is.

    ``updated_at`` moves with every scheduled probe, and also when the monitor is created,
    edited, resumed or (re)scheduled by the worker, so each of those starts a new allowance
    (ADR-16).
    """
    return enabled and now - updated_at > overdue_after(interval_seconds, timeout_seconds)
