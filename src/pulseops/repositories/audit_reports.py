"""Persistence of ``AuditReport`` rows (ARCHITECTURE §6, §12)."""

import uuid
from collections.abc import Collection, Sequence

from sqlalchemy import ColumnElement, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from pulseops.db.models import AuditReport
from pulseops.domain.enums import AuditStatus, Severity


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
