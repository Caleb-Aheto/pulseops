"""Persistence of ``Incident`` rows (ARCHITECTURE §6, §8, §9.3)."""

import uuid
from collections.abc import Sequence
from datetime import datetime
from typing import Final

from sqlalchemy import ColumnElement, case, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from pulseops.db.base import Base
from pulseops.db.models import Incident
from pulseops.domain.enums import IncidentStatus
from pulseops.repositories.integrity import violated_constraint

# Invariant I1 (§6.4): at most one OPEN incident per monitor.
ONE_OPEN_PER_MONITOR: Final = "uq_incidents_one_open_per_monitor"


def is_open_incident_conflict(exc: IntegrityError) -> bool:
    """Whether ``exc`` violated invariant I1 (a second OPEN incident for a monitor)."""
    return violated_constraint(exc, Base.metadata) == ONE_OPEN_PER_MONITOR


class IncidentRepository:
    """Queries and writes for incidents, inside the caller's unit of work."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get(self, incident_id: uuid.UUID) -> Incident | None:
        """Return the incident with ``incident_id``, or ``None``."""
        return await self._session.get(Incident, incident_id)

    async def get_open(self, monitor_id: uuid.UUID) -> Incident | None:
        """Return the monitor's OPEN incident (at most one exists, I1), or ``None``."""
        result = await self._session.execute(
            select(Incident).where(
                Incident.monitor_id == monitor_id, Incident.status == IncidentStatus.OPEN
            )
        )
        return result.scalar_one_or_none()

    async def latest_resolved(self, monitor_id: uuid.UUID) -> Incident | None:
        """Return the monitor's most recently resolved incident, or ``None``."""
        result = await self._session.execute(
            select(Incident)
            .where(Incident.monitor_id == monitor_id, Incident.status == IncidentStatus.RESOLVED)
            .order_by(Incident.resolved_at.desc(), Incident.id)
            .limit(1)
        )
        return result.scalar_one_or_none()

    async def open_since(
        self, monitor_ids: Sequence[uuid.UUID]
    ) -> list[tuple[uuid.UUID, datetime]]:
        """Return ``(monitor_id, opened_at)`` of the OPEN incidents of ``monitor_ids``, newest first."""
        if not monitor_ids:
            return []
        result = await self._session.execute(
            select(Incident.monitor_id, Incident.opened_at)
            .where(Incident.monitor_id.in_(monitor_ids), Incident.status == IncidentStatus.OPEN)
            .order_by(Incident.opened_at.desc(), Incident.id)
        )
        return [(monitor_id, opened_at) for monitor_id, opened_at in result]

    async def intervals_overlapping(
        self, monitor_id: uuid.UUID, start: datetime, end: datetime
    ) -> list[tuple[datetime, datetime | None]]:
        """Return ``(opened_at, resolved_at)`` of the monitor's incidents overlapping the window.

        An incident overlaps ``(start, end]`` when it opened at or before ``end`` and is still
        open or resolved after ``start``. ``resolved_at`` is ``None`` for an open incident.
        """
        result = await self._session.execute(
            select(Incident.opened_at, Incident.resolved_at).where(
                Incident.monitor_id == monitor_id,
                Incident.opened_at <= end,
                or_(Incident.resolved_at.is_(None), Incident.resolved_at > start),
            )
        )
        return [(opened_at, resolved_at) for opened_at, resolved_at in result]

    async def add(self, incident: Incident) -> Incident:
        """Insert ``incident``; a clash with I1 raises ``IntegrityError`` on flush."""
        self._session.add(incident)
        await self.flush()
        return incident

    async def flush(self) -> None:
        """Flush pending writes; callers detect I1 with :func:`is_open_incident_conflict`."""
        await self._session.flush()

    async def list(
        self,
        *,
        status: IncidentStatus | None = None,
        monitor_id: uuid.UUID | None = None,
        limit: int,
        offset: int,
    ) -> tuple[Sequence[Incident], int]:
        """Return one page of incidents, open first then newest first, and the total count."""
        filters: list[ColumnElement[bool]] = []
        if status is not None:
            filters.append(Incident.status == status)
        if monitor_id is not None:
            filters.append(Incident.monitor_id == monitor_id)
        count = await self._session.execute(
            select(func.count()).select_from(Incident).where(*filters)
        )
        open_first = case((Incident.status == IncidentStatus.OPEN, 0), else_=1)
        page = await self._session.execute(
            select(Incident)
            .where(*filters)
            .order_by(open_first, Incident.opened_at.desc(), Incident.id)
            .limit(limit)
            .offset(offset)
        )
        return page.scalars().all(), count.scalar_one()
