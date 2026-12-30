"""Persistence of ``AuditReport`` rows (ARCHITECTURE §6, §12)."""

import uuid
from collections.abc import Collection, Sequence
from datetime import datetime
from typing import Any, cast

from sqlalchemy import ColumnElement, CursorResult, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from pulseops.db.models import AuditReport
from pulseops.domain.enums import AuditStatus, Severity
from pulseops.repositories.batches import delete_batch


class AuditReportRepository:
    """Queries and writes for audit reports, inside the caller's unit of work."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get(self, report_id: uuid.UUID) -> AuditReport | None:
        """Return the report with ``report_id``, or ``None``."""
        return await self._session.get(AuditReport, report_id)

    async def add(self, report: AuditReport) -> AuditReport:
        """Insert ``report`` and flush it."""
        self._session.add(report)
        await self._session.flush()
        return report

    async def fail_running_created_before(
        self, cutoff: datetime, *, error_message: str, completed_at: datetime
    ) -> int:
        """Mark every report still ``running`` and created before ``cutoff`` ``failed``.

        One conditional ``UPDATE``, so a report that finishes meanwhile is never overwritten.
        Returns how many reports it changed.
        """
        result = await self._session.execute(
            update(AuditReport)
            .where(AuditReport.status == AuditStatus.RUNNING, AuditReport.created_at < cutoff)
            .values(
                status=AuditStatus.FAILED, error_message=error_message, completed_at=completed_at
            )
            .execution_options(synchronize_session=False)
        )
        # A bulk UPDATE always returns a cursor result, which carries the row count.
        return cast(CursorResult[Any], result).rowcount

    async def delete_created_before(self, cutoff: datetime, *, limit: int) -> int:
        """Delete the ``limit`` oldest reports created before ``cutoff``; return how many."""
        return await delete_batch(
            self._session,
            AuditReport,
            AuditReport.id,
            AuditReport.created_at < cutoff,
            order_by=AuditReport.created_at,
            limit=limit,
        )

    async def list(
        self,
        *,
        monitor_id: uuid.UUID | None = None,
        severities: Collection[Severity] | None = None,
        status: AuditStatus | None = None,
        limit: int,
        offset: int,
    ) -> tuple[Sequence[AuditReport], int]:
        """Return one page of reports, newest first, and the total count.

        ``severities`` keeps only reports whose ``max_severity`` is one of them, ``status`` only
        reports in that status. The count runs in SQL, and the page never reads the ``summary``
        and ``findings`` payloads: using either attribute on a listed report raises.
        """
        filters: list[ColumnElement[bool]] = []
        if monitor_id is not None:
            filters.append(AuditReport.monitor_id == monitor_id)
        if severities is not None:
            filters.append(AuditReport.max_severity.in_(list(severities)))
        if status is not None:
            filters.append(AuditReport.status == status)
        count = await self._session.execute(
            select(func.count()).select_from(AuditReport).where(*filters)
        )
        page = await self._session.execute(
            select(AuditReport)
            .options(
                defer(AuditReport.summary, raiseload=True),
                defer(AuditReport.findings, raiseload=True),
            )
            .where(*filters)
            .order_by(AuditReport.created_at.desc(), AuditReport.id)
            .limit(limit)
            .offset(offset)
        )
        return page.scalars().all(), count.scalar_one()
