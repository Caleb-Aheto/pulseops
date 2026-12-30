"""The worker's heartbeat: written by the worker, read by ``/readyz`` (ARCHITECTURE §8.7, ADR-16)."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pulseops.core.clock import Clock
from pulseops.domain.enums import WorkerState
from pulseops.domain.freshness import worker_state
from pulseops.repositories.worker_heartbeats import WorkerHeartbeatRepository
from pulseops.services.unit_of_work import unit_of_work

# A quarter of `freshness.WORKER_STALE_AFTER`: three beats may be lost before the worker is stale.
HEARTBEAT_INTERVAL: Final = timedelta(seconds=15)


@dataclass(frozen=True, slots=True)
class WorkerLiveness:
    """The worker's state at ``checked_at``, by the server's clock."""

    state: WorkerState
    last_seen_at: datetime | None
    checked_at: datetime


class WorkerHeartbeatService:
    """Record and read the worker's heartbeat. One unit of work per call."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], clock: Clock) -> None:
        self._session_factory = session_factory
        self._clock = clock

    async def beat(self, *, alert_webhook_configured: bool | None = None) -> None:
        """Record that the worker is alive now, and whether it has an alert webhook (§8.6).

        The API may run with other settings, so only the worker can say that; ``None`` means
        that it did not.
        """
        async with unit_of_work(self._session_factory) as session:
            await WorkerHeartbeatRepository(session).record(
                self._clock.now(), alert_webhook_configured=alert_webhook_configured
            )

    async def liveness(self) -> WorkerLiveness:
        """Whether the worker is reporting, and when it last did."""
        async with unit_of_work(self._session_factory) as session:
            last_seen_at = await WorkerHeartbeatRepository(session).last_seen_at()
        now = self._clock.now()
        return WorkerLiveness(worker_state(last_seen_at, now), last_seen_at, now)
