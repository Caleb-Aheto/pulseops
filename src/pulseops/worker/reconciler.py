"""Keep the scheduler's probe jobs in step with the enabled monitors (ARCHITECTURE §8.4, ADR-2).

The database is the source of truth (ADR-3). Each :meth:`Reconciler.sync` diffs the enabled
monitors' ``(id, interval)`` pairs against the ``probe:<uuid>`` jobs: it adds missing jobs,
removes jobs of deleted or paused monitors and reschedules jobs whose interval changed. Other
jobs (reconcile, retention) are left alone.
"""

import logging
import random
import uuid
from dataclasses import dataclass
from datetime import timedelta
from functools import partial

from apscheduler.schedulers.asyncio import AsyncIOScheduler

from pulseops.core.clock import Clock
from pulseops.core.errors import NotFoundError
from pulseops.core.logging import log_event
from pulseops.services.monitors import MonitorService
from pulseops.services.probing import ProbeService
from pulseops.worker.scheduler import (
    JobGuard,
    add_interval_job,
    first_run_delay_bound,
    interval_trigger,
    jitter_seconds,
    misfire_grace_seconds,
    monitor_id_of,
    probe_job_id,
    trigger_interval_seconds,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class ReconcileSummary:
    """The monitors whose probe jobs one :meth:`Reconciler.sync` changed."""

    added: frozenset[uuid.UUID] = frozenset()
    removed: frozenset[uuid.UUID] = frozenset()
    rescheduled: frozenset[uuid.UUID] = frozenset()

    @property
    def changed(self) -> bool:
        """Whether the sync changed any job."""
        return bool(self.added or self.removed or self.rescheduled)


class Reconciler:
    """Diff enabled monitors against ``probe:<uuid>`` jobs and converge the scheduler."""

    def __init__(
        self,
        scheduler: AsyncIOScheduler,
        monitors: MonitorService,
        probes: ProbeService,
        guard: JobGuard,
        clock: Clock,
        rng: random.Random | None = None,
    ) -> None:
        self._scheduler = scheduler
        self._monitors = monitors
        self._probes = probes
        self._guard = guard
        self._clock = clock
        # Spreads first runs only; not security relevant. Tests inject a seeded instance.
        self._rng = rng if rng is not None else random.Random()  # noqa: S311 - scheduling jitter, not cryptography

    async def sync(self) -> ReconcileSummary:
        """Add, remove and reschedule probe jobs so they match the enabled monitors (§8.4)."""
        desired = {
            schedule.monitor_id: schedule.interval_seconds
            for schedule in await self._monitors.enabled_schedules()
        }
        current = self._scheduled_intervals()

        removed = frozenset(current.keys() - desired.keys())
        for monitor_id in sorted(removed):
            self._scheduler.remove_job(probe_job_id(monitor_id))

        rescheduled = frozenset(
            monitor_id
            for monitor_id, interval in desired.items()
            if monitor_id in current and current[monitor_id] != interval
        )
        for monitor_id in sorted(rescheduled):
            self._reschedule(monitor_id, desired[monitor_id])

        added: set[uuid.UUID] = set()
        for monitor_id in sorted(desired.keys() - current.keys()):
            if await self._add(monitor_id, desired[monitor_id]):
                added.add(monitor_id)

        summary = ReconcileSummary(frozenset(added), removed, rescheduled)
        log_event(
            logger,
            "worker.reconciled",
            level=logging.INFO if summary.changed else logging.DEBUG,
            added=len(summary.added),
            removed=len(summary.removed),
            rescheduled=len(summary.rescheduled),
            jobs=len(current) - len(removed) + len(added),
        )
        return summary

    def _scheduled_intervals(self) -> dict[uuid.UUID, int | None]:
        """Map each monitor that has a probe job to the job's interval in seconds."""
        intervals: dict[uuid.UUID, int | None] = {}
        for job in self._scheduler.get_jobs():
            monitor_id = monitor_id_of(job.id)
            if monitor_id is not None:
                intervals[monitor_id] = trigger_interval_seconds(job.trigger)
        return intervals

    async def _add(self, monitor_id: uuid.UUID, interval_seconds: int) -> bool:
        """Reset the monitor's streaks, then add its job; ``False`` if it vanished meanwhile.

        Streaks are reset before the job exists, so its first probe starts from zero (§8.4).
        """
        try:
            await self._probes.reset_streaks(monitor_id)
        except NotFoundError:
            # Deleted between listing and resetting: there is nothing to schedule, and the
            # next sync no longer lists it.
            return False
        delay = self._rng.uniform(0, first_run_delay_bound(interval_seconds))
        add_interval_job(
            self._scheduler,
            probe_job_id(monitor_id),
            self._guard.wrap(
                "probe",
                partial(self._probes.run_scheduled, monitor_id),
                monitor_id=str(monitor_id),
            ),
            interval=timedelta(seconds=interval_seconds),
            first_run=self._clock.now() + timedelta(seconds=delay),
            jitter=jitter_seconds(interval_seconds),
        )
        return True

    def _reschedule(self, monitor_id: uuid.UUID, interval_seconds: int) -> None:
        """Switch the job to the new interval; its next run is one new interval from now."""
        next_run = self._clock.now() + timedelta(seconds=interval_seconds)
        self._scheduler.modify_job(
            probe_job_id(monitor_id),
            trigger=interval_trigger(
                interval_seconds, next_run, jitter=jitter_seconds(interval_seconds)
            ),
            next_run_time=next_run,
            misfire_grace_time=misfire_grace_seconds(interval_seconds),
        )
