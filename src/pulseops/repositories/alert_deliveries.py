"""Persistence of ``AlertDelivery`` rows: the webhook delivery history (ARCHITECTURE §8.6)."""

import uuid
from collections.abc import Sequence
from datetime import datetime
from typing import Any, cast

from sqlalchemy import ColumnElement, CursorResult, delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from pulseops.db.models import AlertDelivery, Monitor
from pulseops.domain.enums import AlertDeliveryStatus


class AlertDeliveryRepository:
    """Queries and writes for alert deliveries, inside the caller's unit of work."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def monitor_exists(self, monitor_id: uuid.UUID) -> bool:
        """Whether the monitor still exists (it may be deleted while its alert is delivered)."""
        result = await self._session.execute(select(Monitor.id).where(Monitor.id == monitor_id))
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

    async def delete_created_before(self, cutoff: datetime) -> int:
        """Delete every delivery created before ``cutoff`` and return how many there were."""
        result = await self._session.execute(
            delete(AlertDelivery)
            .where(AlertDelivery.created_at < cutoff)
            .execution_options(synchronize_session=False)
        )
        # A bulk DELETE always returns a cursor result, which carries the row count.
        return cast(CursorResult[Any], result).rowcount
