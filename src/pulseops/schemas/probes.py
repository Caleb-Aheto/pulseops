"""Probe run and telemetry response models (ARCHITECTURE §8.5, §10)."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict

from pulseops.domain.enums import ProbeOutcome, ProbeTrigger, UptimeWindow


class ProbeRunRead(BaseModel):
    """One persisted probe run: its trigger, outcome and timings."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    monitor_id: uuid.UUID
    trigger: ProbeTrigger
    outcome: ProbeOutcome
    started_at: datetime
    finished_at: datetime
    duration_ms: int
    status_code: int | None
    error_type: str | None
    error_message: str | None
    response_bytes: int | None
    attempts: int


class LatencyPercentiles(BaseModel):
    """Nearest-rank latency percentiles, in milliseconds, of successful runs (§8.5)."""

    model_config = ConfigDict(from_attributes=True)

    p50: int
    p95: int
    p99: int


class UptimeRead(BaseModel):
    """Telemetry summary of one monitor over a window ending now (ARCHITECTURE §8.5, §10)."""

    model_config = ConfigDict(from_attributes=True)

    monitor_id: uuid.UUID
    window: UptimeWindow
    start: datetime
    end: datetime
    total_probes: int
    successful_probes: int
    uptime_pct: float | None
    latency_ms: LatencyPercentiles | None
    incident_count: int
    downtime_seconds: float
