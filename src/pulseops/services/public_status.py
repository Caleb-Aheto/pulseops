"""The public status snapshot behind ``/status`` (ARCHITECTURE §10 row 23, §10.3, ADR-14).

Read-only and anonymous: it reads only monitor ids, names, states and schedules, scheduled-run
outcomes and times, open-incident times and the worker's heartbeat, so nothing else (URLs,
keywords, error text, latencies, audits, alerts, settings) can reach the response. Of the schedules
and the heartbeat only two booleans are shown: ``overdue`` and ``stale`` (§8.7). One unit of work
and at most six SQL statements per call for up to 500 monitors, plus one per further 500.
"""

from datetime import datetime
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pulseops.core.clock import Clock
from pulseops.domain.enums import (
    IncidentStatus,
    ProbeOutcome,
    ProbeTrigger,
    UptimeWindow,
    WorkerState,
)
from pulseops.domain.freshness import is_overdue, worker_state
from pulseops.domain.public_status import check_status, overall_status
from pulseops.domain.stats import WINDOW_DURATIONS, uptime_pct
from pulseops.repositories.incidents import IncidentRepository
from pulseops.repositories.monitors import MonitorRepository
from pulseops.repositories.probe_runs import ProbeRunRepository
from pulseops.repositories.worker_heartbeats import WorkerHeartbeatRepository
from pulseops.schemas.public_status import (
    PublicCheck,
    PublicIncident,
    PublicMonitor,
    PublicStatusRead,
)
from pulseops.services.unit_of_work import unit_of_work

# The heartbeat length on the page, as on the dashboard (§10.2).
PUBLIC_CHECKS: Final = 30


def public_incident_title(monitor_name: str) -> str:
    """The public title of an open incident: the stored one may name an error (§8.3)."""
    return f"{monitor_name} is down"


class PublicStatusService:
    """Build the sanitized, anonymous status snapshot of every enabled monitor."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], clock: Clock) -> None:
        self._session_factory = session_factory
        self._clock = clock

    async def snapshot(self) -> PublicStatusRead:
        """The overall state, each enabled monitor and each of their open incidents, now.

        Paused monitors and their incidents are left out (ADR-14). Uptime follows §8.5:
        scheduled runs only, half-open windows ending now, ``None`` without runs. ``checks``
        are the latest 30 scheduled runs, oldest first. The overall state is never
        ``operational`` while the worker is not reporting or a check is overdue (§8.7).
        """
        now = self._clock.now()
        day = now - WINDOW_DURATIONS[UptimeWindow.ONE_DAY]
        week = now - WINDOW_DURATIONS[UptimeWindow.SEVEN_DAYS]
        scheduled = ProbeTrigger.SCHEDULED
        async with unit_of_work(self._session_factory) as session:
            last_seen_at = await WorkerHeartbeatRepository(session).last_seen_at()
            monitors = await MonitorRepository(session).enabled_statuses()
            ids = [monitor.monitor_id for monitor in monitors]
            runs = ProbeRunRepository(session)
            daily = await runs.window_counts(ids, day, now, scheduled)
            weekly = await runs.window_counts(ids, week, now, scheduled)
            latest = await runs.latest_outcomes(ids, PUBLIC_CHECKS, scheduled)
            open_incidents = await IncidentRepository(session).open_since(ids)

        names = {monitor.monitor_id: monitor.name for monitor in monitors}
        stale = worker_state(last_seen_at, now) is not WorkerState.OK
        overdue = {
            monitor.monitor_id
            for monitor in monitors
            if is_overdue(
                enabled=True,
                updated_at=monitor.updated_at,
                interval_seconds=monitor.interval_seconds,
                timeout_seconds=monitor.timeout_seconds,
                now=now,
            )
        }
        return PublicStatusRead(
            status=overall_status(
                (monitor.status for monitor in monitors), current=not stale and not overdue
            ),
            stale=stale,
            generated_at=now,
            monitors=[
                PublicMonitor(
                    name=monitor.name,
                    status=monitor.status,
                    overdue=monitor.monitor_id in overdue,
                    uptime_24h=_uptime(daily.get(monitor.monitor_id)),
                    uptime_7d=_uptime(weekly.get(monitor.monitor_id)),
                    checks=_checks(latest.get(monitor.monitor_id, [])),
                )
                for monitor in monitors
            ],
            incidents=[
                PublicIncident(
                    monitor_name=names[monitor_id],
                    status=IncidentStatus.OPEN,
                    opened_at=opened_at,
                    title=public_incident_title(names[monitor_id]),
                )
                for monitor_id, opened_at in open_incidents
            ],
        )


def _uptime(counts: tuple[int, int] | None) -> float | None:
    """``uptime_pct`` of ``(total, successful)``; ``None`` without runs (§8.5)."""
    if counts is None:
        return None
    total, successful = counts
    return uptime_pct(successful, total)


def _checks(runs: list[tuple[datetime, ProbeOutcome]]) -> list[PublicCheck]:
    """Newest-first ``(started_at, outcome)`` pairs as public checks, oldest first."""
    return [
        PublicCheck(status=check_status(outcome), checked_at=started_at)
        for started_at, outcome in reversed(runs)
    ]
