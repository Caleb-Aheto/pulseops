"""Alert delivery history, the alerting status and the on-demand test alert (ARCHITECTURE §8.6).

Each finished delivery is one ``alert_deliveries`` row, written after the HTTP exchange: by the
outbox (``services.alert_outbox``, ADR-18) for real alerts, and by :class:`AlertDeliveryService` for
``alert.test``, which is sent at once instead of queued because someone waits for the answer.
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
from pulseops.domain.freshness import worker_state
from pulseops.repositories.alert_deliveries import AlertDeliveryRepository
from pulseops.repositories.alert_outbox import AlertOutboxRepository
from pulseops.repositories.worker_heartbeats import WorkerHeartbeatRepository
from pulseops.schemas.alerts import AlertDeliveryRead, AlertingStatusRead
from pulseops.schemas.common import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, Page
from pulseops.services.alerts import (
    DeliveryOutcome,
    Sleep,
    open_webhook_sender,
    webhook_test_alert,
)
from pulseops.services.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

WEBHOOK_NOT_CONFIGURED_DETAIL = (
    "No alert webhook is configured. Set PULSEOPS_ALERT_WEBHOOK_URL to an http(s) webhook URL "
    "(for example a Discord or Slack incoming webhook) and restart PulseOps to enable alerts."
)


async def add_delivery(session: AsyncSession, outcome: DeliveryOutcome) -> None:
    """Insert ``outcome`` in the caller's transaction; a deleted monitor is stored as ``NULL``."""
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


class AlertDeliveryService:
    """Record, list and test webhook deliveries, and report on alerting. One unit of work each."""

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
        """Store ``outcome`` as one row."""
        async with unit_of_work(self._session_factory) as session:
            await add_delivery(session, outcome)

    async def status(self) -> AlertingStatusRead:
        """Whether real alerts can go out now, and which are waiting.

        The worker sends them, so its own report of its webhook counts, not this process's setting,
        which only decides whether a test alert can be sent.
        """
        async with unit_of_work(self._session_factory) as session:
            heartbeat = await WorkerHeartbeatRepository(session).get()
            waiting = await AlertOutboxRepository(session).summary()
        last_seen_at = heartbeat.last_seen_at if heartbeat is not None else None
        return AlertingStatusRead(
            worker=worker_state(last_seen_at, self._clock.now()),
            worker_webhook_configured=(
                heartbeat.alert_webhook_configured if heartbeat is not None else None
            ),
            api_webhook_configured=bool(self._settings.alert_webhook_url.get_secret_value()),
            pending=waiting.pending,
            oldest_pending_at=waiting.oldest_created_at,
            last_error=waiting.last_error,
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
        async with open_webhook_sender(url, clock=self._clock, sleep=self._sleep) as sender:
            outcome = await sender.deliver(webhook_test_alert(self._clock.now()))
        await self.record(outcome)
        log_event(
            logger,
            "alert.test_sent",
            delivery_id=str(outcome.id),
            status=outcome.status.value,
            attempts=outcome.attempts,
        )
        return AlertDeliveryRead.model_validate(outcome)
