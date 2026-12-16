"""APScheduler construction, per-job options and error isolation (ARCHITECTURE §8.4, §9.3).

Every job body runs inside :class:`JobGuard`, so an exception is logged as ``worker.job_error``
and never reaches the scheduler. The guard also tracks running jobs so shutdown can wait for
them (§11: at most 10 s).
"""

import asyncio
import logging
import uuid
from collections.abc import Awaitable, Callable, Coroutine
from datetime import UTC, datetime, timedelta
from typing import Final

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.interval import IntervalTrigger

from pulseops.core.logging import log_event

logger = logging.getLogger(__name__)

PROBE_JOB_PREFIX: Final = "probe:"
WATCH_JOB_PREFIX: Final = "watch:"
# The first run of a newly added probe job lands at now + uniform(0, min(interval, this)).
MAX_FIRST_RUN_DELAY_SECONDS: Final = 30
MAX_JITTER_SECONDS: Final = 5

type JobBody = Callable[[], Awaitable[object]]
type GuardedJob = Callable[[], Coroutine[None, None, None]]


def build_scheduler() -> AsyncIOScheduler:
    """An ``AsyncIOScheduler`` in UTC whose jobs never overlap and coalesce missed runs."""
    return AsyncIOScheduler(timezone=UTC, job_defaults={"max_instances": 1, "coalesce": True})


def probe_job_id(monitor_id: uuid.UUID) -> str:
    """The id of a monitor's probe job: ``probe:<uuid>``."""
    return f"{PROBE_JOB_PREFIX}{monitor_id}"


def watch_job_id(index: int) -> str:
    """The id of the job that polls the ``index``-th ``PULSEOPS_WATCH_PATHS`` entry (§12.5)."""
    return f"{WATCH_JOB_PREFIX}{index}"


def monitor_id_of(job_id: str) -> uuid.UUID | None:
    """The monitor id in a ``probe:<uuid>`` job id; ``None`` for any other job."""
    if not job_id.startswith(PROBE_JOB_PREFIX):
        return None
    try:
        return uuid.UUID(job_id.removeprefix(PROBE_JOB_PREFIX))
    except ValueError:
        return None


def misfire_grace_seconds(interval_seconds: int) -> int:
    """How late a run may start and still execute: ``max(1, interval // 2)`` (§8.4)."""
    return max(1, interval_seconds // 2)


def jitter_seconds(interval_seconds: int) -> int:
    """The trigger jitter of a probe job: ``min(5, interval // 10)`` (§8.4)."""
    return min(MAX_JITTER_SECONDS, interval_seconds // 10)


def first_run_delay_bound(interval_seconds: int) -> int:
    """The upper bound of a new probe job's random first-run delay (§8.4)."""
    return min(interval_seconds, MAX_FIRST_RUN_DELAY_SECONDS)


def interval_trigger(interval_seconds: int, start: datetime, *, jitter: int = 0) -> IntervalTrigger:
    """An interval trigger in UTC that first fires at ``start``."""
    return IntervalTrigger(
        seconds=interval_seconds, start_date=start, timezone=UTC, jitter=jitter or None
    )


def trigger_interval_seconds(trigger: object) -> int | None:
    """The interval of an ``IntervalTrigger`` in whole seconds; ``None`` for other triggers."""
    if isinstance(trigger, IntervalTrigger):
        return round(trigger.interval.total_seconds())
    return None


def add_interval_job(
    scheduler: AsyncIOScheduler,
    job_id: str,
    func: GuardedJob,
    *,
    interval: timedelta,
    first_run: datetime,
    jitter: int = 0,
) -> None:
    """Add (or replace) the job ``job_id``: first run at ``first_run``, then every ``interval``."""
    seconds = round(interval.total_seconds())
    scheduler.add_job(
        func,
        trigger=interval_trigger(seconds, first_run, jitter=jitter),
        id=job_id,
        name=job_id,
        next_run_time=first_run,
        misfire_grace_time=misfire_grace_seconds(seconds),
        replace_existing=True,
    )


class JobGuard:
    """Run job bodies so that no exception reaches the scheduler; track running jobs (§9.3)."""

    def __init__(self) -> None:
        self._running: set[asyncio.Task[object]] = set()

    @property
    def running(self) -> int:
        """How many guarded jobs are executing right now."""
        return len(self._running)

    def wrap(self, job: str, body: JobBody, **fields: object) -> GuardedJob:
        """Return a coroutine function that runs ``body`` and logs any exception it raises.

        ``CancelledError`` is not an ``Exception``, so it still propagates.
        """

        async def run_guarded() -> None:
            task = asyncio.current_task()
            if task is not None:
                self._running.add(task)
            try:
                await body()
            except Exception:  # noqa: BLE001 - the worker job wrapper (§9.3): the scheduler must never die from a job
                log_event(
                    logger,
                    "worker.job_error",
                    level=logging.ERROR,
                    exc_info=True,
                    job=job,
                    **fields,
                )
            finally:
                if task is not None:
                    self._running.discard(task)

        return run_guarded

    async def drain(self, grace_seconds: float) -> set[asyncio.Task[object]]:
        """Wait up to ``grace_seconds`` for running jobs to finish; return those still running."""
        running = set(self._running)
        if not running:
            return set()
        _, pending = await asyncio.wait(running, timeout=grace_seconds)
        return pending
