"""Alert delivery history response model (ARCHITECTURE §8.6, §10 rows 20-21)."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict

from pulseops.domain.enums import AlertDeliveryStatus, AlertEvent, Severity


class AlertDeliveryRead(BaseModel):
    """One webhook delivery: what was sent, how it ended and how many attempts it took."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    event_type: AlertEvent
    severity: Severity
    title: str
    monitor_id: uuid.UUID | None
    monitor_name: str | None
    status: AlertDeliveryStatus
    attempts: int
    http_status: int | None
    error_summary: str | None
    created_at: datetime
    completed_at: datetime
