"""The dashboard's overview of every monitor (ARCHITECTURE §8.5, §10 row 24)."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict

from pulseops.domain.enums import ProbeOutcome, ProbeTrigger, UptimeWindow
from pulseops.schemas.common import Page
from pulseops.schemas.monitors import MonitorRead
from pulseops.schemas.probes import LatencyPercentiles


class OverviewUptime(BaseModel):
    """Scheduled-run counts, uptime and latency over the window, as in ``UptimeRead`` (§8.5)."""

    model_config = ConfigDict(from_attributes=True)

    total_probes: int
    successful_probes: int
    uptime_pct: float | None
    latency_ms: LatencyPercentiles | None


class OverviewRun(BaseModel):
    """One recent run, for the heartbeat bar. Its error text is only in ``ProbeRunRead``."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    trigger: ProbeTrigger
    outcome: ProbeOutcome
    started_at: datetime
    duration_ms: int
    status_code: int | None
    error_type: str | None


class MonitorOverview(BaseModel):
    """One monitor with its telemetry and its latest runs of any trigger, newest first."""

    model_config = ConfigDict(from_attributes=True)

    monitor: MonitorRead
    uptime: OverviewUptime
    recent_runs: list[OverviewRun]


class OverviewRead(Page[MonitorOverview]):
    """One page of monitors, ordered by name, over one ``window`` ending at ``end``."""

    window: UptimeWindow
    start: datetime
    end: datetime
