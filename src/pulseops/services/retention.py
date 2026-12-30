"""Retention: prune old probe runs, alert deliveries and audit reports (ARCHITECTURE §13).

``PULSEOPS_RETENTION_DAYS`` covers probe runs and the webhook delivery history
(``alert_deliveries``, §8.6); ``PULSEOPS_AUDIT_RETENTION_DAYS`` covers audit reports, whose rows are
far larger. Incidents keep their history: the database sets ``opening_probe_run_id`` and
``resolving_probe_run_id`` to ``NULL`` when the run they point at is pruned.

Rows go in batches of ``PRUNE_BATCH_ROWS``, each its own short transaction with a pause after it, so
a large backlog never holds SQLite's single write lock for long (ADR-17). :meth:`RetentionService.stop`
ends a prune after the batch in progress; the next run continues where it stopped.
"""

import asyncio
import logging
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pulseops.core.clock import Clock
from pulseops.core.config import Settings
from pulseops.core.logging import log_event
from pulseops.repositories.alert_deliveries import AlertDeliveryRepository
from pulseops.repositories.audit_reports import AuditReportRepository
from pulseops.repositories.monitors import MonitorRepository
from pulseops.repositories.probe_runs import ProbeRunRepository
from pulseops.services.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

PRUNE_BATCH_ROWS: Final = 500
# Between batches: lets a writer waiting for SQLite's lock take its turn.
PRUNE_PAUSE_SECONDS: Final = 0.05

type Sleep = Callable[[float], Awaitable[None]]
type BatchDelete = Callable[[AsyncSession], Awaitable[int]]


class RetentionService:
    """Delete history past its retention window, one short transaction per batch."""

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
        self._retention = timedelta(days=settings.retention_days)
        self._audit_retention = timedelta(days=settings.audit_retention_days)
        self._sleep = sleep
        self._stopping = False

    def stop(self) -> None:
        """End any running prune after its current batch, and make later ones do nothing."""
        self._stopping = True

    async def prune(self) -> int:
        """Delete what is older than ``now - retention_days``; return the probe runs deleted.

        Probe runs go by ``started_at`` and alert deliveries by ``created_at``; a row exactly
        at the cutoff is kept. Batches already committed stay deleted if a later one fails.
        """
        cutoff = self._clock.now() - self._retention
        async with unit_of_work(self._session_factory) as session:
            monitor_ids = await MonitorRepository(session).ids()
        deleted = 0
        for monitor_id in monitor_ids:
            deleted += await self._delete_batches(
                lambda session, monitor_id=monitor_id: ProbeRunRepository(
                    session
                ).delete_started_before(monitor_id, cutoff, limit=PRUNE_BATCH_ROWS)
            )
        deliveries = await self._delete_batches(
            lambda session: AlertDeliveryRepository(session).delete_created_before(
                cutoff, limit=PRUNE_BATCH_ROWS
            )
        )
        log_event(
            logger,
            "retention.pruned",
            deleted=deleted,
            alert_deliveries_deleted=deliveries,
            cutoff=cutoff,
            retention_days=self._retention.days,
        )
        return deleted

    async def prune_audit_reports(self) -> int:
        """Delete reports created before ``now - audit_retention_days``; return how many.

        By age only: a cap on the number of reports would let one noisy log push out the
        findings of every other. A report exactly at the cutoff is kept.
        """
        cutoff = self._clock.now() - self._audit_retention
        deleted = await self._delete_batches(
            lambda session: AuditReportRepository(session).delete_created_before(
                cutoff, limit=PRUNE_BATCH_ROWS
            )
        )
        log_event(
            logger,
            "retention.audits_pruned",
            deleted=deleted,
            cutoff=cutoff,
            audit_retention_days=self._audit_retention.days,
        )
        return deleted

    async def _delete_batches(self, delete: BatchDelete) -> int:
        """Run ``delete`` in its own transaction until a batch is not full, or :meth:`stop`."""
        total = 0
        while not self._stopping:
            async with unit_of_work(self._session_factory) as session:
                deleted = await delete(session)
            total += deleted
            if deleted:
                await self._sleep(PRUNE_PAUSE_SECONDS)
            if deleted < PRUNE_BATCH_ROWS:
                break
        return total
