"""Persistence of ``Monitor`` rows (ARCHITECTURE §6, §9.3)."""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import ColumnElement, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from pulseops.core.errors import ConflictError
from pulseops.db.base import Base
from pulseops.db.models import Monitor
from pulseops.domain.enums import MonitorStatus
from pulseops.repositories.integrity import violated_constraint

NAME_CONSTRAINT = "uq_monitors_name"


def name_taken(name: str) -> ConflictError:
    """The ``monitor_name_taken`` conflict for ``name``."""
    return ConflictError("monitor_name_taken", f"A monitor named {name!r} already exists.")


@dataclass(frozen=True, slots=True)
class EnabledStatus:
    """What the public status page reads of one enabled monitor (§10.3)."""

    monitor_id: uuid.UUID
    name: str
    status: MonitorStatus
    updated_at: datetime
    interval_seconds: int
    timeout_seconds: float


class MonitorRepository:
    """Queries and writes for monitors, inside the caller's unit of work."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get(self, monitor_id: uuid.UUID) -> Monitor | None:
        """Return the monitor with ``monitor_id``, or ``None``."""
        return await self._session.get(Monitor, monitor_id)

    async def get_for_update(self, monitor_id: uuid.UUID) -> Monitor | None:
        """Return the monitor, locking its row until the transaction ends (a no-op on SQLite).

        The row is re-read even if the session already holds it, so the caller sees the
        state it locked.
        """
        result = await self._session.execute(
            select(Monitor)
            .where(Monitor.id == monitor_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        return result.scalar_one_or_none()

    async def ids(self) -> Sequence[uuid.UUID]:
        """Return the id of every monitor, enabled or not, ordered by id."""
        result = await self._session.execute(select(Monitor.id).order_by(Monitor.id))
        return result.scalars().all()

    async def enabled_schedules(self) -> list[tuple[uuid.UUID, int]]:
        """Return ``(id, interval_seconds)`` for every enabled monitor, ordered by id."""
        result = await self._session.execute(
            select(Monitor.id, Monitor.interval_seconds)
            .where(Monitor.enabled.is_(True))
            .order_by(Monitor.id)
        )
        return [(monitor_id, interval) for monitor_id, interval in result]

    async def enabled_statuses(self) -> list[EnabledStatus]:
        """Return the name, state and schedule of every enabled monitor, ordered by name.

        Only these columns are read: the public status page (§10.3) never loads a URL.
        """
        result = await self._session.execute(
            select(
                Monitor.id,
                Monitor.name,
                Monitor.status,
                Monitor.updated_at,
                Monitor.interval_seconds,
                Monitor.timeout_seconds,
            )
            .where(Monitor.enabled.is_(True))
            .order_by(Monitor.name)
        )
        return [EnabledStatus(*row) for row in result]

    async def get_by_name(self, name: str) -> Monitor | None:
        """Return the monitor called ``name``, or ``None``."""
        result = await self._session.execute(select(Monitor).where(Monitor.name == name))
        return result.scalar_one_or_none()

    async def add(self, monitor: Monitor) -> Monitor:
        """Insert ``monitor``; a name clash raises ``ConflictError(monitor_name_taken)``."""
        self._session.add(monitor)
        await self.flush(monitor.name)
        return monitor

    async def flush(self, name: str) -> None:
        """Flush pending writes; a clash on ``uq_monitors_name`` becomes a ``ConflictError``.

        ``name`` is the monitor name being written, used only in the error detail.
        """
        try:
            await self._session.flush()
        except IntegrityError as exc:
            if violated_constraint(exc, Base.metadata) == NAME_CONSTRAINT:
                raise name_taken(name) from exc
            raise

    async def delete(self, monitor: Monitor) -> None:
        """Delete ``monitor``; the database cascades to its probe runs and incidents."""
        await self._session.delete(monitor)
        await self._session.flush()

    async def list(
        self,
        *,
        enabled: bool | None = None,
        status: MonitorStatus | None = None,
        limit: int,
        offset: int,
    ) -> tuple[Sequence[Monitor], int]:
        """Return one page of monitors ordered by ``name``, and the total matching count."""
        filters: list[ColumnElement[bool]] = []
        if enabled is not None:
            filters.append(Monitor.enabled == enabled)
        if status is not None:
            filters.append(Monitor.status == status)
        count = await self._session.execute(
            select(func.count()).select_from(Monitor).where(*filters)
        )
        page = await self._session.execute(
            select(Monitor).where(*filters).order_by(Monitor.name).limit(limit).offset(offset)
        )
        return page.scalars().all(), count.scalar_one()
