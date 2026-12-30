"""Persistence of ``AlertDelivery`` rows: the webhook delivery history (ARCHITECTURE §8.6)."""

import uuid
from collections.abc import Sequence
from datetime import datetime

from sqlalchemy import ColumnElement, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from pulseops.db.models import AlertDelivery, Monitor
from pulseops.domain.enums import AlertDeliveryStatus
from pulseops.repositories.batches import delete_batch


class AlertDeliveryRepository:
    """Queries and writes for alert deliveries, inside the caller's unit of work."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def monitor_exists(self, monitor_id: uuid.UUID) -> bool:
        """Whether the monitor still exists (it may be deleted while its alert is delivered).

        PostgreSQL keeps it from being deleted until the caller's transaction ends, so a row that
        references it can be inserted; SQLite has one writer at a time and ignores the lock.
        """
        result = await self._session.execute(
            select(Monitor.id)
            .where(Monitor.id == monitor_id)
            .with_for_update(read=True, key_share=True)
        )
        return result.scalar_one_or_none() is not None

    async def add(self, delivery: AlertDelivery) -> AlertDelivery:
        """Insert ``delivery`` and flush it."""
        self._session.add(delivery)
        await self._session.flush()
        return delivery

    async def list(
        self, *, status: AlertDeliveryStatus | None = None, limit: int, offset: int
    ) -> tuple[Sequence[AlertDelivery], int]:
        """Return one page of deliveries, newest ``created_at`` first, and the total count."""
        filters: list[ColumnElement[bool]] = []
        if status is not None:
            filters.append(AlertDelivery.status == status)
        count = await self._session.execute(
            select(func.count()).select_from(AlertDelivery).where(*filters)
        )
        page = await self._session.execute(
            select(AlertDelivery)
            .where(*filters)
            .order_by(AlertDelivery.created_at.desc(), AlertDelivery.id)
            .limit(limit)
            .offset(offset)
        )
        return page.scalars().all(), count.scalar_one()

    async def delete_created_before(self, cutoff: datetime, *, limit: int) -> int:
        """Delete the ``limit`` oldest deliveries created before ``cutoff``; return how many."""
        return await delete_batch(
            self._session,
            AlertDelivery,
            AlertDelivery.id,
            AlertDelivery.created_at < cutoff,
            order_by=AlertDelivery.created_at,
            limit=limit,
        )
