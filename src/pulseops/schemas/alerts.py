"""Alert delivery history and alerting status response models (ARCHITECTURE §8.6, §10)."""

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict

from pulseops.domain.enums import AlertDeliveryStatus, AlertEvent, Severity, WorkerState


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


class AlertingStatusRead(BaseModel):
    """Whether real alerts can go out, and what is waiting (row 25).

    ``worker_webhook_configured`` is what the worker last reported, so it is current only while
    ``worker`` is ``ok``; ``null`` means that it never said. ``api_webhook_configured`` is about the
    API's own setting, which only the test alert uses.
    """

    worker: WorkerState
    worker_webhook_configured: bool | None
    api_webhook_configured: bool
    pending: int
    oldest_pending_at: datetime | None
    last_error: str | None
