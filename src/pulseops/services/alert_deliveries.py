"""Alert delivery history and the on-demand test alert (ARCHITECTURE §8.6, ADR-13).

:class:`AlertDeliveryService` is the webhook notifier's recorder: each finished delivery is one
``alert_deliveries`` row, written in its own unit of work after the delivery, never inside a
probe, incident, TLS or audit transaction. It also lists the history and sends ``alert.test``
through the same delivery and retry pipeline as every other alert.
"""

import asyncio
import logging

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pulseops.core.clock import Clock
from pulseops.core.config import Settings
from pulseops.core.errors import ConflictError, DomainValidationError
from pulseops.core.logging import log_event
from pulseops.db.models import AlertDelivery
from pulseops.domain.enums import AlertDeliveryStatus
from pulseops.repositories.alert_deliveries import AlertDeliveryRepository
from pulseops.schemas.alerts import AlertDeliveryRead
from pulseops.schemas.common import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, Page
from pulseops.services.alerts import (
    DeliveryOutcome,
    Sleep,
    open_webhook_notifier,
    webhook_test_alert,
)
from pulseops.services.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

WEBHOOK_NOT_CONFIGURED_DETAIL = (
    "No alert webhook is configured. Set PULSEOPS_ALERT_WEBHOOK_URL to an http(s) webhook URL "
    "(for example a Discord or Slack incoming webhook) and restart PulseOps to enable alerts."
)


class AlertDeliveryService:
    """Record, list and test webhook deliveries. One unit of work per call."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        clock: Clock,
        settings: Settings,
        *,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        self._session_factory = session_factory
        self._clock = clock
        self._settings = settings
        self._sleep = sleep

    async def record(self, outcome: DeliveryOutcome) -> None:
        """Store ``outcome`` as one row; a monitor deleted meanwhile is stored as ``NULL``."""
        async with unit_of_work(self._session_factory) as session:
            repository = AlertDeliveryRepository(session)
            monitor_id = outcome.monitor_id
            if monitor_id is not None and not await repository.monitor_exists(monitor_id):
                monitor_id = None
            await repository.add(
                AlertDelivery(
                    id=outcome.id,
                    event_type=outcome.event_type,
                    severity=outcome.severity,
                    title=outcome.title,
                    monitor_id=monitor_id,
                    monitor_name=outcome.monitor_name,
                    status=outcome.status,
                    attempts=outcome.attempts,
                    http_status=outcome.http_status,
                    error_summary=outcome.error_summary,
                    created_at=outcome.created_at,
                    completed_at=outcome.completed_at,
                )
            )

    async def list(
        self,
        *,
        status: AlertDeliveryStatus | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
        offset: int = 0,
    ) -> Page[AlertDeliveryRead]:
        """Return one page of deliveries, newest first, optionally of one ``status`` only."""
        if not 1 <= limit <= MAX_PAGE_LIMIT:
            raise DomainValidationError(f"limit must be between 1 and {MAX_PAGE_LIMIT}.")
        if offset < 0:
            raise DomainValidationError("offset must be zero or greater.")
        async with unit_of_work(self._session_factory) as session:
            deliveries, total = await AlertDeliveryRepository(session).list(
                status=status, limit=limit, offset=offset
            )
            items = [AlertDeliveryRead.model_validate(delivery) for delivery in deliveries]
        return Page[AlertDeliveryRead](items=items, total=total, limit=limit, offset=offset)

    async def send_test(self) -> AlertDeliveryRead:
        """Send ``alert.test`` to the configured webhook now, with retries; record and return it.

        Raises ``ConflictError(webhook_not_configured)`` when ``PULSEOPS_ALERT_WEBHOOK_URL`` is
        empty. A failed delivery is not an error: it is recorded and returned as ``failed``.
        """
        url = self._settings.alert_webhook_url.get_secret_value()
        if not url:
            raise ConflictError("webhook_not_configured", WEBHOOK_NOT_CONFIGURED_DETAIL)
        async with open_webhook_notifier(url, clock=self._clock, sleep=self._sleep) as notifier:
            outcome = await notifier.deliver(webhook_test_alert(self._clock.now()))
        # Recorded here rather than by the notifier, so a database failure reaches the caller.
        await self.record(outcome)
        log_event(
            logger,
            "alert.test_sent",
            delivery_id=str(outcome.id),
            status=outcome.status.value,
            attempts=outcome.attempts,
        )
        return AlertDeliveryRead.model_validate(outcome)
