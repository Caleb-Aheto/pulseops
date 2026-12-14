"""Uptime and latency telemetry for one monitor (ARCHITECTURE §8.5, §10 rows 11-12, §11).

Read-only. ``summarize`` issues a bounded number of SQL statements whatever the volume of
history: the monitor lookup, the window's scheduled runs and the overlapping incidents.
Percentiles are computed in Python for portability across SQLite and PostgreSQL.
"""

import uuid
from datetime import datetime

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pulseops.core.clock import Clock
from pulseops.core.errors import DomainValidationError, NotFoundError
from pulseops.domain.enums import ProbeOutcome, ProbeTrigger, UptimeWindow
from pulseops.domain.stats import (
    WINDOW_DURATIONS,
    Interval,
    overlap_seconds,
    percentile,
    uptime_pct,
)
from pulseops.repositories.incidents import IncidentRepository
from pulseops.repositories.monitors import MonitorRepository
from pulseops.repositories.probe_runs import ProbeRunRepository
from pulseops.schemas.common import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, Page
from pulseops.schemas.probes import LatencyPercentiles, ProbeRunRead, UptimeRead
from pulseops.services.unit_of_work import unit_of_work

# `monitor show` lists this many recent runs (§11).
LATEST_RUNS_DEFAULT = 10


def _not_found(monitor_id: uuid.UUID) -> NotFoundError:
    return NotFoundError("monitor", f"Monitor {monitor_id} not found.")


class UptimeService:
    """Summarize a monitor's uptime, latency and downtime, and list its latest runs."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], clock: Clock) -> None:
        self._session_factory = session_factory
        self._clock = clock

    async def summarize(
        self, monitor_id: uuid.UUID, window: UptimeWindow = UptimeWindow.ONE_DAY
    ) -> UptimeRead:
        """Telemetry over ``window`` ending now (§8.5).

        Only scheduled runs with ``start < started_at ≤ end`` count; latency percentiles use
        the successful ones. Downtime sums each overlapping incident's interval clipped to the
        window, an open incident lasting until now.
        """
        end = self._clock.now()
        span = Interval(end - WINDOW_DURATIONS[window], end)
        async with unit_of_work(self._session_factory) as session:
            if await MonitorRepository(session).get(monitor_id) is None:
                raise _not_found(monitor_id)
            runs = await ProbeRunRepository(session).outcomes_between(
                monitor_id, span.start, span.end, ProbeTrigger.SCHEDULED
            )
            incidents = await IncidentRepository(session).intervals_overlapping(
                monitor_id, span.start, span.end
            )

        latencies = sorted(
            duration for outcome, duration in runs if outcome is ProbeOutcome.SUCCESS
        )
        downtime = sum(
            overlap_seconds(Interval(opened_at, resolved_at or end), span)
            for opened_at, resolved_at in incidents
        )
        return UptimeRead(
            monitor_id=monitor_id,
            window=window,
            start=span.start,
            end=span.end,
            total_probes=len(runs),
            successful_probes=len(latencies),
            uptime_pct=uptime_pct(len(latencies), len(runs)),
            latency_ms=_latency(latencies),
            incident_count=len(incidents),
            downtime_seconds=round(downtime, 3),
        )

    async def latest_runs(
        self, monitor_id: uuid.UUID, limit: int = LATEST_RUNS_DEFAULT
    ) -> list[ProbeRunRead]:
        """The monitor's ``limit`` most recent runs (scheduled and manual), newest first."""
        if not 1 <= limit <= MAX_PAGE_LIMIT:
            raise DomainValidationError(f"limit must be between 1 and {MAX_PAGE_LIMIT}.")
        async with unit_of_work(self._session_factory) as session:
            if await MonitorRepository(session).get(monitor_id) is None:
                raise _not_found(monitor_id)
            runs = await ProbeRunRepository(session).latest(monitor_id, limit)
            return [ProbeRunRead.model_validate(run) for run in runs]

    async def list_runs(
        self,
        monitor_id: uuid.UUID,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        outcome: ProbeOutcome | None = None,
        trigger: ProbeTrigger | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
        offset: int = 0,
    ) -> Page[ProbeRunRead]:
        """One page of the monitor's probe history, newest ``started_at`` first (§10 row 11).

        ``since`` (inclusive) and ``until`` (exclusive) must be timezone-aware, with
        ``since ≤ until``. ``outcome`` and ``trigger`` filter on equality.
        """
        if not 1 <= limit <= MAX_PAGE_LIMIT:
            raise DomainValidationError(f"limit must be between 1 and {MAX_PAGE_LIMIT}.")
        if offset < 0:
            raise DomainValidationError("offset must be zero or greater.")
        if any(bound is not None and bound.utcoffset() is None for bound in (since, until)):
            raise DomainValidationError("since and until must include a timezone.")
        if since is not None and until is not None and since > until:
            raise DomainValidationError("since must not be later than until.")
        async with unit_of_work(self._session_factory) as session:
            if await MonitorRepository(session).get(monitor_id) is None:
                raise _not_found(monitor_id)
            runs, total = await ProbeRunRepository(session).list(
                monitor_id,
                since=since,
                until=until,
                outcome=outcome,
                trigger=trigger,
                limit=limit,
                offset=offset,
            )
            items = [ProbeRunRead.model_validate(run) for run in runs]
        return Page[ProbeRunRead](items=items, total=total, limit=limit, offset=offset)


def _latency(latencies: list[int]) -> LatencyPercentiles | None:
    """p50/p95/p99 of successful-run durations; ``None`` when there are none."""
    p50, p95, p99 = (percentile(latencies, p) for p in (50, 95, 99))
    if p50 is None or p95 is None or p99 is None:
        return None
    return LatencyPercentiles(p50=p50, p95=p95, p99=p99)
