"""Retention: prune old probe runs and alert deliveries (ARCHITECTURE §13 ``PULSEOPS_RETENTION_DAYS``).

Incidents keep their history: the database sets ``opening_probe_run_id`` and
``resolving_probe_run_id`` to ``NULL`` when the run they point at is pruned. The webhook
delivery history (``alert_deliveries``, §8.6) shares the same window, so it stays bounded.
"""

import logging
from datetime import timedelta

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pulseops.core.clock import Clock
from pulseops.core.config import Settings
from pulseops.core.logging import log_event
from pulseops.repositories.alert_deliveries import AlertDeliveryRepository
from pulseops.repositories.probe_runs import ProbeRunRepository
from pulseops.services.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)


class RetentionService:
    """Delete probe runs and alert deliveries older than ``retention_days``, in one transaction."""

    def __init__(
        self, session_factory: async_sessionmaker[AsyncSession], clock: Clock, settings: Settings
    ) -> None:
        self._session_factory = session_factory
        self._clock = clock
        self._retention = timedelta(days=settings.retention_days)

    async def prune(self) -> int:
        """Delete what is older than ``now - retention_days``; return the probe runs deleted.

        Probe runs go by ``started_at`` and alert deliveries by ``created_at``; a row exactly
        at the cutoff is kept. Both deletions commit together.
        """
        cutoff = self._clock.now() - self._retention
        async with unit_of_work(self._session_factory) as session:
            deleted = await ProbeRunRepository(session).delete_started_before(cutoff)
            deliveries = await AlertDeliveryRepository(session).delete_created_before(cutoff)
        log_event(
            logger,
            "retention.pruned",
            deleted=deleted,
            alert_deliveries_deleted=deliveries,
            cutoff=cutoff,
            retention_days=self._retention.days,
        )
        return deleted
