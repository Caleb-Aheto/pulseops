"""Probe run response models (ARCHITECTURE §10)."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict

from pulseops.domain.enums import ProbeOutcome, ProbeTrigger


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
