"""Persistence of ``ProbeRun`` rows (ARCHITECTURE §6, §7)."""

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from itertools import batched
from typing import Any, Final

from sqlalchemy import ColumnElement, Row, case, func, select, union_all
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute

from pulseops.db.models import ProbeRun
from pulseops.domain.enums import ProbeOutcome, ProbeTrigger
from pulseops.repositories.batches import delete_batch

# SQLite's default limit on the terms of one compound SELECT (SQLITE_MAX_COMPOUND_SELECT).
UNION_BRANCHES: Final = 500


@dataclass(frozen=True, slots=True)
class WindowStats:
    """One monitor's run counts and nearest-rank latency percentiles over a window (§8.5).

    The percentiles are ``None`` when no run succeeded.
    """

    total: int
    successful: int
    p50: int | None
    p95: int | None
    p99: int | None


@dataclass(frozen=True, slots=True)
class RecentRun:
    """What a heartbeat bar shows of one run: never its error text (§10 row 24)."""

    id: uuid.UUID
    trigger: ProbeTrigger
    outcome: ProbeOutcome
    started_at: datetime
    duration_ms: int
    status_code: int | None
    error_type: str | None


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

    async def window_counts(
        self,
        monitor_ids: Sequence[uuid.UUID],
        start: datetime,
        end: datetime,
        trigger: ProbeTrigger,
    ) -> dict[uuid.UUID, tuple[int, int]]:
        """Return ``{monitor_id: (total, successful)}`` of runs with ``start < started_at ≤ end``.

        One statement for all ``monitor_ids``; a monitor without such runs is absent.
        """
        if not monitor_ids:
            return {}
        successful = func.sum(case((ProbeRun.outcome == ProbeOutcome.SUCCESS, 1), else_=0))
        result = await self._session.execute(
            select(ProbeRun.monitor_id, func.count(), successful)
            .where(
                ProbeRun.monitor_id.in_(monitor_ids),
                ProbeRun.trigger == trigger,
                ProbeRun.started_at > start,
                ProbeRun.started_at <= end,
            )
            .group_by(ProbeRun.monitor_id)
        )
        return {monitor_id: (total, int(ok)) for monitor_id, total, ok in result}

    async def window_stats(
        self,
        monitor_ids: Sequence[uuid.UUID],
        start: datetime,
        end: datetime,
        trigger: ProbeTrigger,
    ) -> dict[uuid.UUID, WindowStats]:
        """Return each monitor's statistics of runs with ``start < started_at ≤ end``.

        One statement for all ``monitor_ids``; a monitor without such runs is absent. The
        percentiles follow :func:`pulseops.domain.stats.percentile`: the smallest duration whose
        cumulative count of successful runs reaches ``p %`` of them. Runs are first counted per
        distinct duration, so only that short histogram is ever sorted, and the arithmetic stays
        in integers on SQLite and PostgreSQL alike.
        """
        if not monitor_ids:
            return {}
        runs = (
            select(
                ProbeRun.monitor_id.label("monitor_id"),
                # NULL for a failed run: it counts in the total, never in the latency.
                case((ProbeRun.outcome == ProbeOutcome.SUCCESS, ProbeRun.duration_ms)).label("ms"),
            )
            .where(
                ProbeRun.monitor_id.in_(monitor_ids),
                ProbeRun.trigger == trigger,
                ProbeRun.started_at > start,
                ProbeRun.started_at <= end,
            )
            .subquery("window_runs")
        )
        histogram = (
            select(runs.c.monitor_id, runs.c.ms, func.count().label("runs"))
            .group_by(runs.c.monitor_id, runs.c.ms)
            .subquery("histogram")
        )
        successes = case((histogram.c.ms.is_(None), 0), else_=histogram.c.runs)
        ranked = select(
            histogram,
            func.sum(successes)
            .over(partition_by=histogram.c.monitor_id, order_by=histogram.c.ms, rows=(None, 0))
            .label("reached"),
            func.sum(successes).over(partition_by=histogram.c.monitor_id).label("successful"),
        ).subquery("ranked")

        def nearest_rank(p: int) -> ColumnElement[int | None]:
            reached = ranked.c.reached * 100 >= ranked.c.successful * p
            # MIN ignores the NULL bucket of failed runs, wherever the database sorts it.
            return func.min(case((reached, ranked.c.ms)))

        result = await self._session.execute(
            select(
                ranked.c.monitor_id,
                func.sum(ranked.c.runs),
                func.max(ranked.c.successful),
                nearest_rank(50),
                nearest_rank(95),
                nearest_rank(99),
            ).group_by(ranked.c.monitor_id)
        )
        return {
            monitor_id: WindowStats(int(total), int(successful), p50, p95, p99)
            for monitor_id, total, successful, p50, p95, p99 in result
        }

    async def _latest_per_monitor(
        self,
        monitor_ids: Sequence[uuid.UUID],
        limit: int,
        columns: Sequence[InstrumentedAttribute[Any]],
        *criteria: ColumnElement[bool],
    ) -> dict[uuid.UUID, list[Row[Any]]]:
        """Each monitor's ``limit`` latest runs as ``(monitor_id, *columns)`` rows, newest first.

        One ``UNION ALL`` statement of per-monitor ``LIMIT`` queries for every
        ``UNION_BRANCHES`` monitors, so each branch walks the ``(monitor_id, started_at)`` index.
        A ``ROW_NUMBER()`` over all monitors would be one statement, but it would read their whole
        history. ``columns`` must include ``started_at``.
        """
        latest: dict[uuid.UUID, list[Row[Any]]] = {}
        for chunk in batched(monitor_ids, UNION_BRANCHES):
            branches = [
                select(ProbeRun.monitor_id, *columns)
                .where(ProbeRun.monitor_id == monitor_id, *criteria)
                .order_by(ProbeRun.started_at.desc(), ProbeRun.id)
                .limit(limit)
                .subquery()
                for monitor_id in chunk
            ]
            statement = union_all(*(select(branch) for branch in branches))
            for row in await self._session.execute(statement):
                latest.setdefault(row.monitor_id, []).append(row)
        for runs in latest.values():
            runs.sort(key=lambda run: run.started_at, reverse=True)
        return latest

    async def latest_runs(
        self, monitor_ids: Sequence[uuid.UUID], limit: int
    ) -> dict[uuid.UUID, list[RecentRun]]:
        """Return each monitor's ``limit`` latest runs of any trigger, newest first.

        One statement per ``UNION_BRANCHES`` monitors; a monitor without runs is absent.
        """
        columns = (
            ProbeRun.id,
            ProbeRun.trigger,
            ProbeRun.outcome,
            ProbeRun.started_at,
            ProbeRun.duration_ms,
            ProbeRun.status_code,
            ProbeRun.error_type,
        )
        latest = await self._latest_per_monitor(monitor_ids, limit, columns)
        return {
            monitor_id: [RecentRun(*row[1:]) for row in rows] for monitor_id, rows in latest.items()
        }

    async def latest_outcomes(
        self, monitor_ids: Sequence[uuid.UUID], limit: int, trigger: ProbeTrigger
    ) -> dict[uuid.UUID, list[tuple[datetime, ProbeOutcome]]]:
        """Return each monitor's ``limit`` latest ``(started_at, outcome)`` with ``trigger``.

        Newest first. One statement per ``UNION_BRANCHES`` monitors; a monitor without such runs
        is absent.
        """
        latest = await self._latest_per_monitor(
            monitor_ids,
            limit,
            (ProbeRun.started_at, ProbeRun.outcome),
            ProbeRun.trigger == trigger,
        )
        return {
            monitor_id: [(row.started_at, row.outcome) for row in rows]
            for monitor_id, rows in latest.items()
        }

    async def delete_started_before(
        self, monitor_id: uuid.UUID, cutoff: datetime, *, limit: int
    ) -> int:
        """Delete the monitor's ``limit`` oldest runs started before ``cutoff``; return how many.

        Per monitor, because the index is ``(monitor_id, started_at)``: no index starts with
        ``started_at``. The database sets incidents' ``opening_probe_run_id`` and
        ``resolving_probe_run_id`` to ``NULL`` for the deleted runs (``ON DELETE SET NULL``).
        """
        return await delete_batch(
            self._session,
            ProbeRun,
            ProbeRun.id,
            ProbeRun.monitor_id == monitor_id,
            ProbeRun.started_at < cutoff,
            order_by=ProbeRun.started_at,
            limit=limit,
        )

    async def list(
        self,
        monitor_id: uuid.UUID,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        outcome: ProbeOutcome | None = None,
        trigger: ProbeTrigger | None = None,
        limit: int,
        offset: int,
    ) -> tuple[Sequence[ProbeRun], int]:
        """Return one page of the monitor's runs, newest first, and the total count.

        ``since`` and ``until`` bound ``started_at`` as the half-open range ``[since, until)``.
        """
        filters: list[ColumnElement[bool]] = [ProbeRun.monitor_id == monitor_id]
        if since is not None:
            filters.append(ProbeRun.started_at >= since)
        if until is not None:
            filters.append(ProbeRun.started_at < until)
        if outcome is not None:
            filters.append(ProbeRun.outcome == outcome)
        if trigger is not None:
            filters.append(ProbeRun.trigger == trigger)
        count = await self._session.execute(
            select(func.count()).select_from(ProbeRun).where(*filters)
        )
        page = await self._session.execute(
            select(ProbeRun)
            .where(*filters)
            .order_by(ProbeRun.started_at.desc(), ProbeRun.id)
            .limit(limit)
            .offset(offset)
        )
        return page.scalars().all(), count.scalar_one()
