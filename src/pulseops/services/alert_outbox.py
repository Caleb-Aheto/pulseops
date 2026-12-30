"""The durable alert outbox: queue alerts with what they announce, then send them (§8.6, ADR-18).

:meth:`AlertOutboxService.enqueue` writes an alert in the transaction of the incident, TLS change or
audit report it is about, so both are saved or neither is. :meth:`AlertOutboxService.dispatch_due`,
the worker's ``alert_dispatch`` job, sends what is due and moves each finished alert to the
``alert_deliveries`` history in one transaction. Nothing waits in memory: a restart continues where
the last process stopped.

Delivery is at least once. A crash between the webhook's answer and the commit sends the alert
again, with the same ``id`` in its payload.
"""

import asyncio
import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pulseops.core.clock import Clock
from pulseops.core.config import Settings
from pulseops.core.errors import PulseOpsError
from pulseops.core.logging import log_event
from pulseops.db.models import AlertOutbox
from pulseops.domain.enums import AlertDeliveryStatus
from pulseops.repositories.alert_outbox import AlertOutboxRepository
from pulseops.services.alert_deliveries import add_delivery
from pulseops.services.alerts import (
    ALERT_TIMEOUT_SECONDS,
    Alert,
    Attempt,
    DeliveryOutcome,
    WebhookSender,
    alert_payload,
    open_webhook_sender,
    stored_title,
)
from pulseops.services.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

DISPATCH_INTERVAL: Final = timedelta(seconds=5)
# Alerts sent per run, one after another; the next run continues with the rest.
DISPATCH_BATCH: Final = 100
# With the delays below, a webhook may be down for about 3.5 h before an alert is given up.
OUTBOX_MAX_ATTEMPTS: Final = 10
OUTBOX_BACKOFF_SECONDS: Final = 5.0
OUTBOX_BACKOFF_LIMIT_SECONDS: Final = 3600.0
# How long a claim lasts if its sender dies. It must outlast an attempt, which ends after
# ALERT_TIMEOUT_SECONDS whatever the webhook does, plus the write after it (SQLite waits up to 5 s
# for its lock), or a slow answer would be sent twice.
CLAIM_LEASE: Final = timedelta(seconds=max(30.0, ALERT_TIMEOUT_SECONDS + 15.0))
# How long `audit watch` may keep sending after it was stopped.
STOP_GRACE_SECONDS: Final = 5.0


def outbox_retry_delay(attempt: int) -> float:
    """The wait after failed attempt ``attempt`` (1-based): 5 s, tripling up to an hour."""
    return min(OUTBOX_BACKOFF_SECONDS * 3 ** (attempt - 1), OUTBOX_BACKOFF_LIMIT_SECONDS)


class AlertOutboxService:
    """Queue alerts durably and send them to one webhook."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        clock: Clock,
        sender: WebhookSender,
    ) -> None:
        self._session_factory = session_factory
        self._clock = clock
        self._sender = sender
        self._stopping = False

    def stop(self) -> None:
        """End a running dispatch after its current alert, and make later ones do nothing."""
        self._stopping = True

    async def enqueue(self, session: AsyncSession, alert: Alert) -> None:
        """Add ``alert`` to the outbox in the caller's transaction, due at once."""
        now = self._clock.now()
        row_id = uuid.uuid4()
        await AlertOutboxRepository(session).add(
            AlertOutbox(
                id=row_id,
                event_type=alert.event,
                severity=alert.severity,
                title=stored_title(alert),
                monitor_id=alert.monitor.id if alert.monitor is not None else None,
                monitor_name=alert.monitor.name if alert.monitor is not None else None,
                payload=alert_payload(alert, row_id),
                next_attempt_at=now,
                created_at=now,
            )
        )

    async def dispatch_due(self) -> int:
        """Send due alerts one after another; return how many attempts were made.

        Ends when nothing is due, after ``DISPATCH_BATCH`` alerts, on :meth:`stop`, or when the
        webhook is limiting requests. No transaction is open during an HTTP request.
        """
        for made in range(DISPATCH_BATCH):
            if self._stopping:
                return made
            now = self._clock.now()
            async with unit_of_work(self._session_factory) as session:
                row = await AlertOutboxRepository(session).claim_due(
                    now, lease_until=now + CLAIM_LEASE
                )
            if row is None:
                return made
            result = await self._sender.attempt(row.payload)
            if result.ok or not result.retryable or row.attempts >= OUTBOX_MAX_ATTEMPTS:
                await self._finish(row, result)
            else:
                await self._retry(row, result)
            if result.rate_limited:
                return made + 1
        return DISPATCH_BATCH

    async def _finish(self, row: AlertOutbox, result: Attempt) -> None:
        """Move the alert to the history: delivered, or failed for good."""
        # Logged first: the webhook has answered, whatever happens to the write below.
        self._sender.log_end(row.event_type, result, row.attempts)
        async with unit_of_work(self._session_factory) as session:
            outbox = AlertOutboxRepository(session)
            finished = await outbox.finish(row.id, attempts=row.attempts)
            if finished:
                await add_delivery(session, self._outcome(row, result))
            await self._postpone_queue(outbox, result)
        if not finished:
            self._log_claim_lost(row)

    async def _retry(self, row: AlertOutbox, result: Attempt) -> None:
        """Schedule the next attempt, no earlier than the webhook asked for."""
        delay = max(outbox_retry_delay(row.attempts), result.retry_after or 0.0)
        async with unit_of_work(self._session_factory) as session:
            outbox = AlertOutboxRepository(session)
            rescheduled = await outbox.reschedule(
                row.id,
                attempts=row.attempts,
                next_attempt_at=self._clock.now() + timedelta(seconds=delay),
                http_status=result.status_code,
                error=result.summary,
            )
            await self._postpone_queue(outbox, result)
        if rescheduled:
            self._sender.log_retry(row.event_type, result, row.attempts, delay)
        else:
            self._log_claim_lost(row)

    async def _postpone_queue(self, outbox: AlertOutboxRepository, result: Attempt) -> None:
        """Hold back every alert when the webhook sent ``Retry-After``: the limit is its own."""
        if result.retry_after is not None:
            await outbox.postpone_all(self._clock.now() + timedelta(seconds=result.retry_after))

    def _outcome(self, row: AlertOutbox, result: Attempt) -> DeliveryOutcome:
        return DeliveryOutcome(
            id=row.id,
            event_type=row.event_type,
            severity=row.severity,
            title=row.title,
            monitor_id=row.monitor_id,
            monitor_name=row.monitor_name,
            status=AlertDeliveryStatus.DELIVERED if result.ok else AlertDeliveryStatus.FAILED,
            attempts=row.attempts,
            http_status=result.status_code,
            error_summary=result.summary,
            created_at=row.created_at,
            completed_at=self._clock.now(),
        )

    @staticmethod
    def _log_claim_lost(row: AlertOutbox) -> None:
        log_event(
            logger,
            "alert.claim_lost",
            level=logging.WARNING,
            alert_event=row.event_type.value,
            delivery_id=str(row.id),
            attempt=row.attempts,
        )

    @asynccontextmanager
    async def dispatching(
        self, *, interval: timedelta = DISPATCH_INTERVAL, grace_seconds: float = STOP_GRACE_SECONDS
    ) -> AsyncIterator[None]:
        """Dispatch in the background while the block runs, for a process without a scheduler.

        Leaving the block sends what is still due for up to ``grace_seconds`` more. The rest stays
        queued for the worker or the next watch.
        """
        leaving = asyncio.Event()
        task = asyncio.create_task(self._dispatch_until(leaving, interval.total_seconds()))
        try:
            yield
        finally:
            leaving.set()
            await asyncio.wait({task}, timeout=grace_seconds)
            self.stop()
            await task

    async def _dispatch_until(self, leaving: asyncio.Event, interval: float) -> None:
        """Dispatch every ``interval`` seconds, and one last time once ``leaving`` is set."""
        while True:
            last = leaving.is_set()
            try:
                await self.dispatch_due()
            except PulseOpsError as exc:
                log_event(logger, "alert.dispatch_failed", level=logging.WARNING, code=exc.code)
            if last:
                return
            # Woken early by `leaving`; `wait` never raises on its timeout.
            waiter = asyncio.ensure_future(leaving.wait())
            await asyncio.wait({waiter}, timeout=interval)
            waiter.cancel()


@asynccontextmanager
async def open_alert_outbox(
    settings: Settings, session_factory: async_sessionmaker[AsyncSession], clock: Clock
) -> AsyncIterator[AlertOutboxService | None]:
    """Yield the outbox for ``PULSEOPS_ALERT_WEBHOOK_URL``, or ``None`` when it is empty.

    ``None`` queues nothing at all, so the outbox stays empty where no webhook was ever set.
    """
    url = settings.alert_webhook_url.get_secret_value()
    if not url:
        yield None
        return
    async with open_webhook_sender(url, clock=clock) as sender:
        yield AlertOutboxService(session_factory, clock, sender)
