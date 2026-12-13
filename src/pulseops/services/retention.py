"""Retention: prune old probe runs (ARCHITECTURE §13 ``PULSEOPS_RETENTION_DAYS``).

Incidents keep their history: the database sets ``opening_probe_run_id`` and
``resolving_probe_run_id`` to ``NULL`` when the run they point at is pruned.
"""

import logging
from datetime import timedelta

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pulseops.core.clock import Clock
from pulseops.core.config import Settings
from pulseops.core.logging import log_event
from pulseops.repositories.probe_runs import ProbeRunRepository
from pulseops.services.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)


class RetentionService:
    """Delete probe runs older than ``retention_days``. One transaction per prune."""

    def __init__(
        self, session_factory: async_sessionmaker[AsyncSession], clock: Clock, settings: Settings
    ) -> None:
        self._session_factory = session_factory
        self._clock = clock
        self._retention = timedelta(days=settings.retention_days)

    async def prune(self) -> int:
        """Delete every probe run that started before ``now - retention_days``; return the count.

        A run that started exactly at the cutoff is kept.
        """
        cutoff = self._clock.now() - self._retention
        async with unit_of_work(self._session_factory) as session:
            deleted = await ProbeRunRepository(session).delete_started_before(cutoff)
        log_event(
            logger,
            "retention.pruned",
            deleted=deleted,
            cutoff=cutoff,
            retention_days=self._retention.days,
        )
        return deleted
