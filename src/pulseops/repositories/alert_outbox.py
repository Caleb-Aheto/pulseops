"""Persistence of ``AlertOutbox`` rows: alerts waiting for delivery (ARCHITECTURE §8.6, ADR-18).

Several processes may drain the queue (the worker and ``pulseops audit watch``). A claim is one
``UPDATE``, so it needs no row locks or dialect branches: SQLite serializes writers, and on
PostgreSQL the loser of a race re-checks ``next_attempt_at`` and updates nothing. Each claim adds one
to ``attempts``, and every later write names the ``attempts`` it claimed, so a sender whose claim
expired can no longer change a row that another one took over.
"""

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any, cast

from sqlalchemy import CursorResult, and_, delete, exists, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from pulseops.db.models import AlertOutbox


@dataclass(frozen=True, slots=True)
class OutboxSummary:
    """How many alerts wait, since when, and why the oldest failing one is still waiting."""

    pending: int
    oldest_created_at: datetime | None
    last_error: str | None


class AlertOutboxRepository:
    """Queries and writes for undelivered alerts, inside the caller's unit of work."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, row: AlertOutbox) -> None:
        """Insert ``row`` and flush it."""
        self._session.add(row)
        await self._session.flush()

    async def claim_due(self, now: datetime, *, lease_until: datetime) -> AlertOutbox | None:
        """Claim the next due alert until ``lease_until``; ``None`` when none is due.

        A monitor's alerts go oldest first, one at a time (``id`` breaks a ``created_at`` tie), so
        an incident is never announced after its recovery. Alerts without a monitor wait for
        nothing: ``NULL`` equals nothing in SQL, so they are not one shared queue.
        """
        candidate, older = aliased(AlertOutbox), aliased(AlertOutbox)
        has_older = exists().where(
            older.monitor_id == candidate.monitor_id,
            or_(
                older.created_at < candidate.created_at,
                and_(older.created_at == candidate.created_at, older.id < candidate.id),
            ),
        )
        due = (
            select(candidate.id)
            .where(candidate.next_attempt_at <= now, ~has_older)
            .order_by(candidate.next_attempt_at, candidate.created_at, candidate.id)
            .limit(1)
            .scalar_subquery()
        )
        result = await self._session.execute(
            update(AlertOutbox)
            .where(AlertOutbox.id == due, AlertOutbox.next_attempt_at <= now)
            .values(attempts=AlertOutbox.attempts + 1, next_attempt_at=lease_until)
            .returning(AlertOutbox)
            .execution_options(synchronize_session=False)
        )
        return result.scalar_one_or_none()

    async def finish(self, row_id: uuid.UUID, *, attempts: int) -> bool:
        """Delete the alert claimed as ``attempts``; ``False`` if that claim was lost."""
        result = await self._session.execute(
            delete(AlertOutbox)
            .where(AlertOutbox.id == row_id, AlertOutbox.attempts == attempts)
            .execution_options(synchronize_session=False)
        )
        return cast(CursorResult[Any], result).rowcount == 1

    async def reschedule(
        self,
        row_id: uuid.UUID,
        *,
        attempts: int,
        next_attempt_at: datetime,
        http_status: int | None,
        error: str | None,
    ) -> bool:
        """End the claim ``attempts`` with a retry; ``False`` if that claim was lost."""
        result = await self._session.execute(
            update(AlertOutbox)
            .where(AlertOutbox.id == row_id, AlertOutbox.attempts == attempts)
            .values(next_attempt_at=next_attempt_at, last_http_status=http_status, last_error=error)
            .execution_options(synchronize_session=False)
        )
        return cast(CursorResult[Any], result).rowcount == 1

    async def postpone_all(self, until: datetime) -> int:
        """Make no alert due before ``until``; return how many moved.

        Only ever later: an alert already waiting longer than that keeps its own time.
        """
        result = await self._session.execute(
            update(AlertOutbox)
            .where(AlertOutbox.next_attempt_at < until)
            .values(next_attempt_at=until)
            .execution_options(synchronize_session=False)
        )
        return cast(CursorResult[Any], result).rowcount

    async def summary(self) -> OutboxSummary:
        """Count the waiting alerts; the error is that of the oldest one that has failed."""
        totals = await self._session.execute(
            select(func.count(), func.min(AlertOutbox.created_at)).select_from(AlertOutbox)
        )
        pending, oldest = totals.one()
        error = await self._session.execute(
            select(AlertOutbox.last_error)
            .where(AlertOutbox.last_error.is_not(None))
            .order_by(AlertOutbox.created_at, AlertOutbox.id)
            .limit(1)
        )
        return OutboxSummary(pending, oldest, error.scalar_one_or_none())
