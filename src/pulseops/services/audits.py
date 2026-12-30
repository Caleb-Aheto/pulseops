"""Audit runs and reports: persist, run the engine off the event loop, list and get (§12).

``run_audit`` commits a ``running`` report first, runs the pure engine through
``asyncio.to_thread`` (ADR-8) and then records the result in a second unit of work, so a
report is visible while it runs and a failed run still leaves a ``failed`` row behind. A run
whose process dies in between leaves ``running`` behind; the worker's ``fail_interrupted`` ends it.
"""

import asyncio
import logging
import re
import uuid
from collections.abc import Awaitable, Callable, Iterator
from datetime import timedelta
from typing import BinaryIO, Final

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm.attributes import flag_modified

from pulseops.audit import engine
from pulseops.audit.engine import AuditOutcome
from pulseops.core.clock import Clock
from pulseops.core.config import Settings
from pulseops.core.errors import (
    AuditRejectedError,
    DomainValidationError,
    NotFoundError,
    PayloadTooLargeError,
    PulseOpsError,
)
from pulseops.core.logging import log_event
from pulseops.db.models import AuditReport
from pulseops.domain.enums import AuditStatus, LogFormat, Severity
from pulseops.repositories.audit_reports import AuditReportRepository
from pulseops.repositories.monitors import MonitorRepository
from pulseops.schemas.audits import AuditReportRead, AuditReportSummary
from pulseops.schemas.common import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, Page
from pulseops.services.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

type CompletionHook = Callable[[AsyncSession, AuditReportRead], Awaitable[None]]

# The engine reads the source in chunks of this size (§12.1).
CHUNK_BYTES: Final = 64 * 1024
# A report still `running` this long after its start was interrupted (§12.1). The engine reads the
# default 50 MiB cap in seconds, and a slower audit that does finish still records its result.
INTERRUPTED_AFTER: Final = timedelta(minutes=15)
INTERRUPTED_MESSAGE: Final = (
    f"Interrupted: no result was recorded within {INTERRUPTED_AFTER // timedelta(minutes=1)} "
    "minutes of the start, so the audit was marked as failed. The process running it stopped, or "
    "could not save the result."
)
# Column widths of `audit_reports.source_name` and `audit_reports.error_message` (§6.3).
_SOURCE_NAME_MAX: Final = 255
_ERROR_MESSAGE_MAX: Final = 1024
_PATH_SEPARATORS: Final = re.compile(r"[\\/]")
# `Severity` is declared from least to most severe.
_SEVERITY_ORDER: Final = tuple(Severity)


def source_basename(source_name: str) -> str:
    """The file name in ``source_name``, split on ``/`` and ``\\`` on every platform (§15).

    A full path is never stored: ``/var/log/nginx/access.log`` becomes ``access.log``.
    """
    name = _PATH_SEPARATORS.split(source_name.strip())[-1].strip()
    if not name:
        raise DomainValidationError("The source name must end with a file name.")
    return name[:_SOURCE_NAME_MAX]


def severities_at_least(minimum: Severity) -> tuple[Severity, ...]:
    """Every severity as severe as ``minimum`` or more, e.g. ``warning`` and ``critical``."""
    return _SEVERITY_ORDER[_SEVERITY_ORDER.index(minimum) :]


def _read_chunks(source: BinaryIO, max_bytes: int) -> Iterator[bytes]:
    """Yield ``source`` in chunks; raise ``PayloadTooLargeError`` once it passes ``max_bytes``.

    The engine consumes this in its worker thread, so the size cap stops the run mid-stream,
    before parsing completes.
    """
    seen = 0
    while chunk := source.read(CHUNK_BYTES):
        seen += len(chunk)
        if seen > max_bytes:
            raise PayloadTooLargeError(f"The log is larger than the {max_bytes}-byte limit.")
        yield chunk


def _not_found(report_id: uuid.UUID) -> NotFoundError:
    return NotFoundError("audit_report", f"Audit report {report_id} not found.")


def _rejected_detail(report_id: uuid.UUID, outcome: AuditOutcome, limit: float) -> str:
    return (
        f"{outcome.lines_rejected} of {outcome.lines_total} lines failed to parse "
        f"({outcome.reject_ratio:.2%}), above the {limit:.2%} limit. "
        f"Report {report_id} was saved as failed."
    )


class AuditService:
    """Run log audits and read their reports. Each database step is one unit of work."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        clock: Clock,
        settings: Settings,
    ) -> None:
        self._session_factory = session_factory
        self._clock = clock
        self._top_n = settings.audit_top_n
        self._max_reject_ratio = settings.audit_max_reject_ratio

    async def run_audit(
        self,
        source: BinaryIO,
        source_name: str,
        fmt: LogFormat,
        *,
        monitor_id: uuid.UUID | None = None,
        max_bytes: int,
        on_completed: CompletionHook | None = None,
    ) -> AuditReportRead:
        """Audit ``source`` and persist the report; return it when ``completed`` (§12.1).

        ``on_completed`` runs in the transaction that completes the report, so what it writes (the
        live watcher's alert, §8.6) is saved with the report or not at all.

        Raises ``NotFoundError`` for an unknown ``monitor_id``, ``PayloadTooLargeError`` past
        ``max_bytes``, ``DomainValidationError`` for a log spanning over 7 days, and
        ``AuditRejectedError`` when the reject ratio is exceeded. Every failure after the
        ``running`` report is committed leaves it ``failed`` with an ``error_message``.
        """
        name = source_basename(source_name)
        async with unit_of_work(self._session_factory) as session:
            if monitor_id is not None and await MonitorRepository(session).get(monitor_id) is None:
                raise NotFoundError("monitor", f"Monitor {monitor_id} not found.")
            report = await AuditReportRepository(session).add(
                AuditReport(
                    monitor_id=monitor_id,
                    source_name=name,
                    # Unknown until the engine has read the whole source.
                    source_sha256="",
                    source_bytes=0,
                    log_format=fmt,
                    status=AuditStatus.RUNNING,
                    created_at=self._clock.now(),
                )
            )
            report_id = report.id

        try:
            outcome = await asyncio.to_thread(
                engine.run,
                _read_chunks(source, max_bytes),
                fmt,
                top_n=self._top_n,
                max_reject_ratio=self._max_reject_ratio,
            )
        except PulseOpsError as exc:
            await self._record_failure(report_id, exc.detail)
            log_event(
                logger,
                "audit.failed",
                level=logging.WARNING,
                report_id=str(report_id),
                log_format=fmt.value,
                code=exc.code,
            )
            raise

        if outcome.rejected:
            detail = _rejected_detail(report_id, outcome, self._max_reject_ratio)
            await self._record_rejection(report_id, outcome, detail)
            log_event(
                logger,
                "audit.rejected",
                level=logging.WARNING,
                report_id=str(report_id),
                log_format=fmt.value,
                lines_total=outcome.lines_total,
                lines_rejected=outcome.lines_rejected,
            )
            raise AuditRejectedError(report_id, detail)

        result = await self._record_completion(report_id, outcome, on_completed)
        log_event(
            logger,
            "audit.completed",
            report_id=str(report_id),
            log_format=fmt.value,
            lines_total=outcome.lines_total,
            lines_rejected=outcome.lines_rejected,
            findings=len(outcome.findings),
            max_severity=outcome.max_severity.value,
        )
        return result

    async def _record_completion(
        self, report_id: uuid.UUID, outcome: AuditOutcome, on_completed: CompletionHook | None
    ) -> AuditReportRead:
        """Store the engine's result and mark the report ``completed``."""
        async with unit_of_work(self._session_factory) as session:
            report = await self._require(session, report_id)
            _store_source_facts(report, outcome)
            report.status = AuditStatus.COMPLETED
            report.window_start = outcome.window_start
            report.window_end = outcome.window_end
            report.summary = outcome.summary
            report.findings = outcome.findings
            report.max_severity = outcome.max_severity
            report.completed_at = self._clock.now()
            # The real result wins over `fail_interrupted`, even one that commits between this
            # read and the write: flagged, so the UPDATE clears the message it did not see.
            report.error_message = None
            flag_modified(report, "error_message")
            read = AuditReportRead.model_validate(report)
            if on_completed is not None:
                await on_completed(session, read)
            return read

    async def fail_interrupted(self) -> int:
        """Mark reports still ``running`` after ``INTERRUPTED_AFTER`` ``failed``; return how many.

        Any process may run audits (API, CLI, worker), so only a report's age tells a dead run
        from a live one, at worker startup too. A run that finishes later overwrites the mark.
        """
        now = self._clock.now()
        async with unit_of_work(self._session_factory) as session:
            failed = await AuditReportRepository(session).fail_running_created_before(
                now - INTERRUPTED_AFTER, error_message=INTERRUPTED_MESSAGE, completed_at=now
            )
        if failed:
            log_event(
                logger,
                "audit.interrupted",
                level=logging.WARNING,
                reports=failed,
                after_seconds=int(INTERRUPTED_AFTER.total_seconds()),
            )
        return failed

    async def _record_rejection(
        self, report_id: uuid.UUID, outcome: AuditOutcome, detail: str
    ) -> None:
        """Mark the report ``failed``, keeping the source facts but no (untrusted) analysis."""
        async with unit_of_work(self._session_factory) as session:
            report = await self._require(session, report_id)
            _store_source_facts(report, outcome)
            self._mark_failed(report, detail)

    async def _record_failure(self, report_id: uuid.UUID, detail: str) -> None:
        """Mark the report ``failed`` after the engine stopped without an outcome."""
        async with unit_of_work(self._session_factory) as session:
            self._mark_failed(await self._require(session, report_id), detail)

    def _mark_failed(self, report: AuditReport, detail: str) -> None:
        report.status = AuditStatus.FAILED
        report.error_message = detail[:_ERROR_MESSAGE_MAX]
        report.completed_at = self._clock.now()

    @staticmethod
    async def _require(session: AsyncSession, report_id: uuid.UUID) -> AuditReport:
        report = await AuditReportRepository(session).get(report_id)
        if report is None:
            raise _not_found(report_id)
        return report

    async def get(self, report_id: uuid.UUID) -> AuditReportRead:
        """Return the full report with ``report_id`` or raise ``NotFoundError``."""
        async with unit_of_work(self._session_factory) as session:
            return AuditReportRead.model_validate(await self._require(session, report_id))

    async def list(
        self,
        *,
        monitor_id: uuid.UUID | None = None,
        min_severity: Severity | None = None,
        status: AuditStatus | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
        offset: int = 0,
    ) -> Page[AuditReportSummary]:
        """Return one page of reports, newest first, without ``summary`` or ``findings``.

        ``min_severity`` keeps reports whose ``max_severity`` is at least that severe, and
        ``status`` those in that status; together, reports must match both.
        """
        if not 1 <= limit <= MAX_PAGE_LIMIT:
            raise DomainValidationError(f"limit must be between 1 and {MAX_PAGE_LIMIT}.")
        if offset < 0:
            raise DomainValidationError("offset must be zero or greater.")
        severities = severities_at_least(min_severity) if min_severity is not None else None
        async with unit_of_work(self._session_factory) as session:
            reports, total = await AuditReportRepository(session).list(
                monitor_id=monitor_id,
                severities=severities,
                status=status,
                limit=limit,
                offset=offset,
            )
            items = [AuditReportSummary.model_validate(report) for report in reports]
        return Page[AuditReportSummary](items=items, total=total, limit=limit, offset=offset)


def _store_source_facts(report: AuditReport, outcome: AuditOutcome) -> None:
    """Copy the checksum, size and line counters the engine measured onto ``report``."""
    report.source_sha256 = outcome.source_sha256
    report.source_bytes = outcome.source_bytes
    report.lines_total = outcome.lines_total
    report.lines_parsed = outcome.lines_parsed
    report.lines_rejected = outcome.lines_rejected
