"""Persistence of the single ``WorkerHeartbeat`` row (ARCHITECTURE §8.7, ADR-16)."""

from datetime import datetime
from typing import Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from pulseops.db.models import WorkerHeartbeat

# The only id the table's CHECK constraint accepts.
HEARTBEAT_ID: Final = 1


class WorkerHeartbeatRepository:
    """Reads and writes the worker's heartbeat, inside the caller's unit of work."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def last_seen_at(self) -> datetime | None:
        """Return when the worker last reported, or ``None`` if it never did."""
        result = await self._session.execute(
            select(WorkerHeartbeat.last_seen_at).where(WorkerHeartbeat.id == HEARTBEAT_ID)
        )
        return result.scalar_one_or_none()

    async def get(self) -> WorkerHeartbeat | None:
        """Return the row, or ``None`` if no worker ever reported."""
        return await self._session.get(WorkerHeartbeat, HEARTBEAT_ID)

    async def record(self, seen_at: datetime, *, alert_webhook_configured: bool | None) -> None:
        """Insert the row on the first heartbeat, update it on every later one."""
        row = await self.get()
        if row is None:
            row = WorkerHeartbeat(id=HEARTBEAT_ID)
            self._session.add(row)
        row.last_seen_at = seen_at
        row.alert_webhook_configured = alert_webhook_configured
        await self._session.flush()
