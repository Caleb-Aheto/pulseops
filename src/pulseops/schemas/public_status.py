"""Public status page response model (ARCHITECTURE §10 row 23, §10.3, ADR-14).

Everything here is shown to anonymous visitors. It holds names, states, uptime percentages and
times only: never a URL, keyword, error text, HTTP status, latency, header, TLS detail, audit
report, alert delivery or setting. Add a field only after reading ADR-14.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

from pulseops.domain.enums import IncidentStatus, MonitorStatus, SystemStatus


class PublicCheck(BaseModel):
    """One scheduled check: ``up`` when it succeeded, ``down`` for any other outcome."""

    model_config = ConfigDict(from_attributes=True)

    status: Literal[MonitorStatus.UP, MonitorStatus.DOWN]
    checked_at: datetime


class PublicMonitor(BaseModel):
    """One enabled monitor: its name, state, 24 h and 7 d uptime and its latest checks."""

    model_config = ConfigDict(from_attributes=True)

    name: str
    status: MonitorStatus
    uptime_24h: float | None
    uptime_7d: float | None
    checks: list[PublicCheck]


class PublicIncident(BaseModel):
    """An open incident of an enabled monitor; ``title`` is built from the monitor name only."""

    model_config = ConfigDict(from_attributes=True)

    monitor_name: str
    status: IncidentStatus
    opened_at: datetime
    title: str


class PublicStatusRead(BaseModel):
    """``GET /api/v1/public/status``: the overall state, the enabled monitors and open incidents."""

    model_config = ConfigDict(from_attributes=True)

    status: SystemStatus
    generated_at: datetime
    monitors: list[PublicMonitor]
    incidents: list[PublicIncident]
