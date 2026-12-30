"""Every monitor with its telemetry and latest checks, in one read (ARCHITECTURE §10 row 24, ADR-17).

Read-only. It gives the dashboard in four SQL statements per page what used to take two requests
per monitor. The numbers are those of ``UptimeService`` (§8.5), aggregated in the database.
"""

from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pulseops.core.clock import Clock
from pulseops.core.errors import DomainValidationError
from pulseops.domain.enums import ProbeTrigger, UptimeWindow
from pulseops.domain.stats import WINDOW_DURATIONS, uptime_pct
from pulseops.repositories.monitors import MonitorRepository
from pulseops.repositories.probe_runs import ProbeRunRepository, WindowStats
from pulseops.schemas.common import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT
from pulseops.schemas.overview import MonitorOverview, OverviewRead, OverviewRun, OverviewUptime
from pulseops.schemas.probes import LatencyPercentiles
from pulseops.services.monitors import monitor_read
from pulseops.services.unit_of_work import unit_of_work

# The length of the dashboard's heartbeat bar (§10.2).
RECENT_RUNS: Final = 30

_NO_RUNS: Final = WindowStats(total=0, successful=0, p50=None, p95=None, p99=None)


class OverviewService:
    """Read pages of monitors together with their uptime, latency and latest runs."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], clock: Clock) -> None:
        self._session_factory = session_factory
        self._clock = clock

    async def read(
        self,
        window: UptimeWindow = UptimeWindow.ONE_DAY,
        *,
        limit: int = DEFAULT_PAGE_LIMIT,
        offset: int = 0,
    ) -> OverviewRead:
        """One page of monitors ordered by name, over ``window`` ending now.

        Uptime and latency count scheduled runs with ``start < started_at ≤ end`` (§8.5);
        ``recent_runs`` are the latest 30 of any trigger, newest first. At most four SQL
        statements, whatever the number of monitors or the volume of history.
        """
        if not 1 <= limit <= MAX_PAGE_LIMIT:
            raise DomainValidationError(f"limit must be between 1 and {MAX_PAGE_LIMIT}.")
        if offset < 0:
            raise DomainValidationError("offset must be zero or greater.")
        end = self._clock.now()
        start = end - WINDOW_DURATIONS[window]
        async with unit_of_work(self._session_factory) as session:
            monitors, total = await MonitorRepository(session).list(limit=limit, offset=offset)
            ids = [monitor.id for monitor in monitors]
            runs = ProbeRunRepository(session)
            stats = await runs.window_stats(ids, start, end, ProbeTrigger.SCHEDULED)
            latest = await runs.latest_runs(ids, RECENT_RUNS)
            items = [
                MonitorOverview(
                    monitor=monitor_read(monitor, end),
                    uptime=_uptime(stats.get(monitor.id, _NO_RUNS)),
                    recent_runs=[
                        OverviewRun.model_validate(run) for run in latest.get(monitor.id, [])
                    ],
                )
                for monitor in monitors
            ]
        return OverviewRead(
            items=items,
            total=total,
            limit=limit,
            offset=offset,
            window=window,
            start=start,
            end=end,
        )


def _uptime(stats: WindowStats) -> OverviewUptime:
    """``stats`` as a response; ``latency_ms`` is ``None`` when no run succeeded (§8.5)."""
    latency = None
    if stats.p50 is not None and stats.p95 is not None and stats.p99 is not None:
        latency = LatencyPercentiles(p50=stats.p50, p95=stats.p95, p99=stats.p99)
    return OverviewUptime(
        total_probes=stats.total,
        successful_probes=stats.successful,
        uptime_pct=uptime_pct(stats.successful, stats.total),
        latency_ms=latency,
    )
