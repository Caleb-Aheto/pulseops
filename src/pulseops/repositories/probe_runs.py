"""Persistence of ``ProbeRun`` rows (ARCHITECTURE §6, §7)."""

import uuid
from collections.abc import Sequence
from datetime import datetime
from typing import Any, cast

from sqlalchemy import CursorResult, delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from pulseops.db.models import ProbeRun
from pulseops.domain.enums import ProbeOutcome, ProbeTrigger


class ProbeRunRepository:
    """Queries and writes for probe runs, inside the caller's unit of work."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, run: ProbeRun) -> ProbeRun:
        """Insert ``run`` and flush it, so incidents may reference its id."""
        self._session.add(run)
        await self._session.flush()
        return run

    async def latest_started_at(
        self, monitor_id: uuid.UUID, trigger: ProbeTrigger
    ) -> datetime | None:
        """Return when the monitor's most recent run with ``trigger`` started, or ``None``."""
        result = await self._session.execute(
            select(func.max(ProbeRun.started_at)).where(
                ProbeRun.monitor_id == monitor_id, ProbeRun.trigger == trigger
            )
        )
        return result.scalar_one()

    async def latest(self, monitor_id: uuid.UUID, limit: int) -> Sequence[ProbeRun]:
        """Return the monitor's ``limit`` most recent runs of any trigger, newest first."""
        result = await self._session.execute(
            select(ProbeRun)
            .where(ProbeRun.monitor_id == monitor_id)
            .order_by(ProbeRun.started_at.desc(), ProbeRun.id)
            .limit(limit)
        )
        return result.scalars().all()

    async def outcomes_between(
        self, monitor_id: uuid.UUID, start: datetime, end: datetime, trigger: ProbeTrigger
    ) -> list[tuple[ProbeOutcome, int]]:
        """Return ``(outcome, duration_ms)`` of runs with ``trigger`` and ``start < started_at ≤ end``."""
        result = await self._session.execute(
            select(ProbeRun.outcome, ProbeRun.duration_ms).where(
                ProbeRun.monitor_id == monitor_id,
                ProbeRun.trigger == trigger,
                ProbeRun.started_at > start,
                ProbeRun.started_at <= end,
            )
        )
        return [(outcome, duration_ms) for outcome, duration_ms in result]

    async def delete_started_before(self, cutoff: datetime) -> int:
        """Delete every run that started before ``cutoff`` and return how many there were.

        The database sets incidents' ``opening_probe_run_id`` and ``resolving_probe_run_id``
        to ``NULL`` for the deleted runs (``ON DELETE SET NULL``).
        """
        result = await self._session.execute(
            delete(ProbeRun)
            .where(ProbeRun.started_at < cutoff)
            .execution_options(synchronize_session=False)
        )
        # A bulk DELETE always returns a cursor result, which carries the row count.
        return cast(CursorResult[Any], result).rowcount
