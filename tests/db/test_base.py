"""Tests for the portable column types: ``UTCDateTime`` and ``str_enum`` (ARCHITECTURE §6.2)."""

from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy import text
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.exc import IntegrityError, StatementError
from sqlalchemy.ext.asyncio import AsyncSession

from pulseops.db.base import UTCDateTime
from pulseops.db.models import AuditReport, Monitor, ProbeRun
from pulseops.domain.enums import (
    AuditStatus,
    HttpMethod,
    LogFormat,
    MonitorStatus,
    ProbeOutcome,
    ProbeTrigger,
    Severity,
)

PLUS_TWO = timezone(timedelta(hours=2))


def _monitor(**values: object) -> Monitor:
    return Monitor(
        **{"name": "payments-api", "url": "https://payments.example.test/health"} | values
    )


async def test_aware_datetime_round_trips_as_utc(session: AsyncSession):
    written = datetime(2026, 1, 1, 14, 30, 15, 123456, tzinfo=PLUS_TWO)
    monitor = _monitor(last_probe_at=written)
    session.add(monitor)
    await session.flush()

    await session.refresh(monitor)

    assert monitor.last_probe_at == written
    assert monitor.last_probe_at is not None
    assert monitor.last_probe_at.utcoffset() == timedelta(0)
    assert monitor.last_probe_at == datetime(2026, 1, 1, 12, 30, 15, 123456, tzinfo=UTC)
    assert monitor.created_at.utcoffset() == timedelta(0)


async def test_naive_datetime_is_rejected_on_write(session: AsyncSession):
    naive = datetime(2026, 1, 1, 12, 0, tzinfo=UTC).replace(tzinfo=None)
    session.add(_monitor(last_probe_at=naive))

    with pytest.raises(StatementError, match="naive datetime rejected") as excinfo:
        await session.flush()

    assert isinstance(excinfo.value.orig, ValueError)


@pytest.mark.parametrize("dialect_name", ["sqlite", "postgresql"])
def test_utc_datetime_passes_none_through(dialect_name: str):
    dialect = {"sqlite": sqlite.dialect(), "postgresql": postgresql.dialect()}[dialect_name]
    column_type = UTCDateTime()

    assert column_type.process_bind_param(None, dialect) is None
    assert column_type.process_result_value(None, dialect) is None


def test_utc_datetime_normalises_aware_results_to_utc():
    value = datetime(2026, 1, 1, 14, 0, tzinfo=PLUS_TWO)

    result = UTCDateTime().process_result_value(value, postgresql.dialect())

    assert result == value
    assert result is not None
    assert result.tzinfo is UTC


async def test_enums_are_stored_as_their_values(session: AsyncSession):
    now = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
    monitor = _monitor(method=HttpMethod.HEAD, status=MonitorStatus.DOWN)
    session.add(monitor)
    await session.flush()
    session.add_all(
        [
            ProbeRun(
                monitor_id=monitor.id,
                trigger=ProbeTrigger.MANUAL,
                started_at=now,
                finished_at=now,
                duration_ms=5,
                outcome=ProbeOutcome.TIMEOUT,
            ),
            AuditReport(
                source_name="access.log",
                source_sha256="0" * 64,
                source_bytes=0,
                log_format=LogFormat.NGINX_COMBINED,
                status=AuditStatus.COMPLETED,
                max_severity=Severity.CRITICAL,
            ),
        ]
    )
    await session.flush()

    monitors = (await session.execute(text("SELECT method, status FROM monitors"))).one()
    runs = (await session.execute(text("SELECT trigger, outcome FROM probe_runs"))).one()
    reports = (
        await session.execute(text("SELECT log_format, status, max_severity FROM audit_reports"))
    ).one()

    assert tuple(monitors) == ("HEAD", "down")
    assert tuple(runs) == ("manual", "timeout")
    assert tuple(reports) == ("nginx_combined", "completed", "critical")


async def test_enum_check_constraint_rejects_unknown_values(session: AsyncSession):
    session.add(_monitor())
    await session.flush()

    with pytest.raises(IntegrityError, match="ck_monitors_monitor_status"):
        await session.execute(text("UPDATE monitors SET status = 'sideways'"))
