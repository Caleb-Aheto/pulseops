"""``AuditReportRepository``: get, add and the filtered, newest-first page (ARCHITECTURE §10 row 17)."""

import uuid
from collections.abc import Iterator
from datetime import timedelta

import pytest
from sqlalchemy import event
from sqlalchemy.exc import InvalidRequestError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession
from tests.conftest import FROZEN_START

from pulseops.db.models import AuditReport, Monitor
from pulseops.domain.enums import AuditStatus, LogFormat, Severity
from pulseops.repositories.audit_reports import AuditReportRepository


@pytest.fixture
def statements(engine: AsyncEngine) -> Iterator[list[str]]:
    """Every SQL statement the engine runs."""
    seen: list[str] = []

    def record(*args: object) -> None:
        seen.append(str(args[2]))

    event.listen(engine.sync_engine, "before_cursor_execute", record)
    yield seen
    event.remove(engine.sync_engine, "before_cursor_execute", record)


def _report(
    minutes: int,
    severity: Severity = Severity.NONE,
    status: AuditStatus = AuditStatus.COMPLETED,
    **values: object,
) -> AuditReport:
    return AuditReport(
        source_name="access.log",
        source_sha256="0" * 64,
        source_bytes=10,
        log_format=LogFormat.NGINX_COMBINED,
        status=status,
        max_severity=severity,
        created_at=FROZEN_START + timedelta(minutes=minutes),
        **values,
    )


async def test_add_then_get_round_trips(session: AsyncSession):
    repository = AuditReportRepository(session)

    added = await repository.add(_report(0, findings=[{"rule_id": "AUD001"}]))

    session.expunge_all()
    loaded = await repository.get(added.id)
    assert loaded is not None
    assert loaded.findings == [{"rule_id": "AUD001"}]
    assert loaded.created_at == FROZEN_START


async def test_get_missing_returns_none(session: AsyncSession):
    assert await AuditReportRepository(session).get(uuid.uuid4()) is None


async def test_list_filters_by_monitor_and_severities_newest_first(session: AsyncSession):
    monitor = Monitor(
        name="edge",
        url="https://edge.example.test/",
        created_at=FROZEN_START,
        updated_at=FROZEN_START,
    )
    session.add(monitor)
    await session.flush()
    repository = AuditReportRepository(session)
    info = await repository.add(_report(1, Severity.INFO, monitor_id=monitor.id))
    warning = await repository.add(_report(2, Severity.WARNING, monitor_id=monitor.id))
    critical = await repository.add(_report(3, Severity.CRITICAL))

    everything, total = await repository.list(limit=10, offset=0)
    assert [r.id for r in everything] == [critical.id, warning.id, info.id]
    assert total == 3

    severe, total = await repository.list(
        severities=(Severity.WARNING, Severity.CRITICAL), limit=10, offset=0
    )
    assert [r.id for r in severe] == [critical.id, warning.id]
    assert total == 2

    mine, total = await repository.list(monitor_id=monitor.id, limit=1, offset=1)
    assert [r.id for r in mine] == [info.id]
    assert total == 2


async def test_list_counts_a_status_in_sql_without_reading_the_payloads(
    session: AsyncSession, statements: list[str]
):
    repository = AuditReportRepository(session)
    payload = {"summary": {"requests": 1}, "findings": [{"rule_id": "AUD001"}]}
    await repository.add(_report(0, status=AuditStatus.FAILED, **payload))
    newest = await repository.add(_report(1, status=AuditStatus.FAILED, **payload))
    await repository.add(_report(2, Severity.CRITICAL, **payload))
    session.expunge_all()
    statements.clear()

    page, total = await repository.list(status=AuditStatus.FAILED, limit=1, offset=0)

    assert total == 2
    assert [report.id for report in page] == [newest.id]
    # One aggregate and one page of at most `limit` rows, whatever the number of matches.
    count, rows = statements
    assert "count(*)" in count.lower()
    assert "LIMIT" in rows
    for statement in statements:
        assert "audit_reports.status = " in statement
        assert "findings" not in statement
        assert "summary" not in statement
    # Nor can a caller fetch them row by row by accident.
    with pytest.raises(InvalidRequestError):
        _ = page[0].findings
