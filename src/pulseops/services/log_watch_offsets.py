"""Persisted live log watcher positions (ARCHITECTURE §12.5, ADR-15).

:class:`LogWatchOffsetService` is the worker's :class:`~pulseops.services.log_watch.OffsetStore`:
one ``log_watch_offsets`` row per watched file, read once at startup and written after each
handled batch, each call in its own unit of work.
"""

import uuid

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pulseops.core.clock import Clock
from pulseops.db.models import LogWatchOffset
from pulseops.repositories.log_watch_offsets import LogWatchOffsetRepository
from pulseops.services.log_watch import FileIdentity, SavedOffset
from pulseops.services.unit_of_work import unit_of_work


def _identity(device: str | None, inode: str | None) -> FileIdentity | None:
    """Rebuild a stored identity; the CHECK constraint keeps both columns set or both null."""
    if device is None or inode is None:
        return None
    return FileIdentity(int(device), int(inode))


class LogWatchOffsetService:
    """Load and save the position of each watched log file. One unit of work per call."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], clock: Clock) -> None:
        self._session_factory = session_factory
        self._clock = clock

    async def load(self, path_key: str) -> SavedOffset | None:
        """Return the saved position of ``path_key``, or ``None`` if it was never saved."""
        async with unit_of_work(self._session_factory) as session:
            row = await LogWatchOffsetRepository(session).get(path_key)
            if row is None:
                return None
            return SavedOffset(_identity(row.file_device, row.file_inode), row.byte_offset)

    async def save(self, path_key: str, saved: SavedOffset, monitor_id: uuid.UUID | None) -> None:
        """Insert or update the position of ``path_key``.

        Identity numbers are stored as decimal strings. A monitor deleted while the worker
        runs is stored as ``NULL``, like the foreign key's ``ON DELETE SET NULL``.
        """
        device = None if saved.identity is None else str(saved.identity.device)
        inode = None if saved.identity is None else str(saved.identity.inode)
        async with unit_of_work(self._session_factory) as session:
            repository = LogWatchOffsetRepository(session)
            if monitor_id is not None and not await repository.monitor_exists(monitor_id):
                monitor_id = None
            row = await repository.get(path_key)
            if row is None:
                await repository.add(
                    LogWatchOffset(
                        path_key=path_key,
                        file_device=device,
                        file_inode=inode,
                        byte_offset=saved.offset,
                        monitor_id=monitor_id,
                        updated_at=self._clock.now(),
                    )
                )
                return
            row.file_device = device
            row.file_inode = inode
            row.byte_offset = saved.offset
            row.monitor_id = monitor_id
            row.updated_at = self._clock.now()
