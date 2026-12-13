"""Incident response models (ARCHITECTURE §8, §10)."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict

from pulseops.domain.enums import IncidentStatus


class IncidentRead(BaseModel):
    """One incident with its lifecycle timestamps and counters."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    monitor_id: uuid.UUID
    status: IncidentStatus
    title: str
    opened_at: datetime
    resolved_at: datetime | None
    acknowledged_at: datetime | None
    reopen_count: int
    failed_probe_count: int
    last_error: str | None
    opening_probe_run_id: uuid.UUID | None
    resolving_probe_run_id: uuid.UUID | None
