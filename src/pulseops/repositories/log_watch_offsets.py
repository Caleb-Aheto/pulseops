"""Persistence of ``LogWatchOffset`` rows: the live log watcher's read positions (§12.5)."""

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from pulseops.db.models import LogWatchOffset, Monitor


class LogWatchOffsetRepository:
    """Queries and writes for watch offsets, inside the caller's unit of work."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get(self, path_key: str) -> LogWatchOffset | None:
        """Return the saved position of ``path_key``, or ``None`` if it was never saved."""
        result = await self._session.execute(
            select(LogWatchOffset).where(LogWatchOffset.path_key == path_key)
        )
        return result.scalar_one_or_none()

    async def monitor_exists(self, monitor_id: uuid.UUID) -> bool:
        """Whether the monitor still exists (it may be deleted while the worker runs)."""
        result = await self._session.execute(select(Monitor.id).where(Monitor.id == monitor_id))
        return result.scalar_one_or_none() is not None

    async def add(self, offset: LogWatchOffset) -> LogWatchOffset:
        """Insert ``offset`` and flush it."""
        self._session.add(offset)
        await self._session.flush()
        return offset
