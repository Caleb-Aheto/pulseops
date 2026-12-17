"""Tests for the ORM models: defaults, invariants I1/I2/I4 and ON DELETE actions (§6)."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from pulseops.db.models import AuditReport, Incident, Monitor, ProbeRun
from pulseops.domain.enums import (
    AuditStatus,
    HttpMethod,
    IncidentStatus,
    LogFormat,
    MonitorStatus,
    ProbeOutcome,
    ProbeTrigger,
    Severity,
    TlsAlertLevel,
)

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def _monitor(**values: object) -> Monitor:
    defaults = {"name": f"svc-{uuid.uuid4().hex[:8]}", "url": "https://svc.example.test/health"}
    return Monitor(**defaults | values)


def _probe_run(monitor: Monitor, **values: object) -> ProbeRun:
    defaults = {
        "monitor_id": monitor.id,
        "started_at": NOW,
        "finished_at": NOW + timedelta(milliseconds=120),
        "duration_ms": 120,
        "outcome": ProbeOutcome.FAILURE,
    }
    return ProbeRun(**defaults | values)


def _incident(monitor: Monitor, **values: object) -> Incident:
    defaults = {"monitor_id": monitor.id, "title": "svc is down", "opened_at": NOW}
    return Incident(**defaults | values)


def _audit_report(**values: object) -> AuditReport:
    defaults = {
        "source_name": "app.jsonl",
        "source_sha256": "a" * 64,
        "source_bytes": 1024,
        "log_format": LogFormat.JSONL,
    }
    return AuditReport(**defaults | values)


async def _saved_monitor(session: AsyncSession, **values: object) -> Monitor:
    monitor = _monitor(**values)
    session.add(monitor)
    await session.flush()
    return monitor


async def _count(session: AsyncSession, model: type[ProbeRun | Incident]) -> int:
    return (await session.execute(select(func.count()).select_from(model))).scalar_one()


# --- defaults -------------------------------------------------------------------------


async def test_monitor_defaults_are_applied_on_insert(session: AsyncSession):
    monitor = await _saved_monitor(session, name="payments-api")

    await session.refresh(monitor)

    assert isinstance(monitor.id, uuid.UUID)
    assert monitor.method is HttpMethod.GET
    assert monitor.expected_status_codes == [200]
    assert monitor.keyword is None
    assert monitor.interval_seconds == 60
    assert monitor.timeout_seconds == pytest.approx(10.0)
    assert monitor.follow_redirects is True
    assert monitor.verify_tls is True
    assert monitor.failure_threshold == 3
    assert monitor.recovery_threshold == 2
    assert monitor.reopen_cooldown_seconds == 300
    assert monitor.enabled is True
    assert monitor.status is MonitorStatus.UNKNOWN
    assert monitor.consecutive_failures == 0
    assert monitor.consecutive_successes == 0
    assert monitor.last_probe_at is None
    assert monitor.last_status_change_at is None
    assert monitor.tls_expires_at is None
    assert monitor.tls_alert_level is TlsAlertLevel.NONE
    assert monitor.created_at.utcoffset() == timedelta(0)
    assert monitor.updated_at >= monitor.created_at


async def test_monitor_update_refreshes_updated_at_as_aware_utc(session: AsyncSession):
    monitor = await _saved_monitor(session)
    created = monitor.updated_at

    monitor.enabled = False
    await session.flush()
    await session.refresh(monitor)

    assert monitor.updated_at >= created
    assert monitor.updated_at.utcoffset() == timedelta(0)


async def test_probe_run_incident_and_audit_report_defaults(session: AsyncSession):
    monitor = await _saved_monitor(session)
    run, incident, report = _probe_run(monitor), _incident(monitor), _audit_report()
    session.add_all([run, incident, report])
    await session.flush()

    for row in (run, incident, report):
        await session.refresh(row)

    assert run.trigger is ProbeTrigger.SCHEDULED
    assert run.attempts == 1
    assert incident.status is IncidentStatus.OPEN
    assert incident.reopen_count == 0
    assert incident.failed_probe_count == 0
    assert incident.resolved_at is None
    assert report.status is AuditStatus.RUNNING
    assert report.max_severity is Severity.NONE
    assert (report.lines_total, report.lines_parsed, report.lines_rejected) == (0, 0, 0)
    assert report.summary == {}
    assert report.findings == []
    assert report.monitor_id is None
    assert report.created_at.utcoffset() == timedelta(0)


# --- I1: at most one OPEN incident per monitor ----------------------------------------


async def test_second_open_incident_for_a_monitor_raises_integrity_error(session: AsyncSession):
    monitor = await _saved_monitor(session)
    session.add(_incident(monitor))
    await session.flush()

    session.add(_incident(monitor, opened_at=NOW + timedelta(minutes=5)))
    with pytest.raises(IntegrityError):
        await session.flush()


async def test_resolved_incidents_do_not_block_a_new_open_incident(session: AsyncSession):
    monitor, other = await _saved_monitor(session), await _saved_monitor(session)
    session.add_all(
        [
            _incident(monitor, status=IncidentStatus.RESOLVED, resolved_at=NOW),
            _incident(monitor, status=IncidentStatus.RESOLVED, resolved_at=NOW),
            _incident(monitor, opened_at=NOW + timedelta(hours=1)),
            _incident(other),
        ]
    )
    await session.flush()

    assert await _count(session, Incident) == 4


# --- I2: resolved_at IS NULL <=> status = 'open' --------------------------------------


@pytest.mark.parametrize(
    ("status", "resolved_at"),
    [(IncidentStatus.OPEN, NOW), (IncidentStatus.RESOLVED, None)],
    ids=["open-with-resolved-at", "resolved-without-resolved-at"],
)
async def test_incident_resolved_at_must_match_status(
    session: AsyncSession, status: IncidentStatus, resolved_at: datetime | None
):
    monitor = await _saved_monitor(session)
    session.add(_incident(monitor, status=status, resolved_at=resolved_at))

    with pytest.raises(IntegrityError, match="ck_incidents_resolved_at_matches_status"):
        await session.flush()


# --- I4: 0 < timeout < interval, 10 <= interval <= 86400 ------------------------------


@pytest.mark.parametrize(
    ("values", "constraint"),
    [
        ({"interval_seconds": 60, "timeout_seconds": 60.0}, "timeout_below_interval"),
        ({"interval_seconds": 60, "timeout_seconds": 90.0}, "timeout_below_interval"),
        ({"interval_seconds": 60, "timeout_seconds": 0.0}, "timeout_below_interval"),
        ({"interval_seconds": 9, "timeout_seconds": 5.0}, "interval_range"),
        ({"interval_seconds": 86401}, "interval_range"),
    ],
    ids=["timeout-equals-interval", "timeout-above-interval", "zero-timeout", "short", "long"],
)
async def test_monitor_timing_outside_i4_is_rejected(
    session: AsyncSession, values: dict[str, object], constraint: str
):
    session.add(_monitor(**values))

    with pytest.raises(IntegrityError, match=f"ck_monitors_{constraint}"):
        await session.flush()


async def test_monitor_timing_at_i4_boundaries_is_accepted(session: AsyncSession):
    session.add_all(
        [
            _monitor(interval_seconds=10, timeout_seconds=9.99),
            _monitor(interval_seconds=86400, timeout_seconds=60.0),
        ]
    )

    await session.flush()


# --- ON DELETE actions ----------------------------------------------------------------


async def test_deleting_monitor_cascades_to_probe_runs_and_incidents(session: AsyncSession):
    monitor = await _saved_monitor(session)
    run = _probe_run(monitor)
    session.add(run)
    await session.flush()
    session.add(_incident(monitor, opening_probe_run_id=run.id))
    await session.flush()

    # ORM delete: passive_deletes leaves the children to the database's ON DELETE CASCADE.
    await session.delete(monitor)
    await session.flush()

    assert await _count(session, ProbeRun) == 0
    assert await _count(session, Incident) == 0


async def test_deleting_monitor_sets_audit_report_monitor_to_null(session: AsyncSession):
    monitor = await _saved_monitor(session)
    report = _audit_report(monitor_id=monitor.id)
    session.add(report)
    await session.flush()

    await session.execute(delete(Monitor).where(Monitor.id == monitor.id))

    monitor_id = await session.scalar(
        select(AuditReport.monitor_id).where(AuditReport.id == report.id)
    )
    assert monitor_id is None


async def test_deleting_probe_runs_sets_incident_references_to_null(session: AsyncSession):
    monitor = await _saved_monitor(session)
    opening, resolving = _probe_run(monitor), _probe_run(monitor, outcome=ProbeOutcome.SUCCESS)
    session.add_all([opening, resolving])
    await session.flush()
    incident = _incident(
        monitor,
        status=IncidentStatus.RESOLVED,
        resolved_at=NOW + timedelta(minutes=10),
        opening_probe_run_id=opening.id,
        resolving_probe_run_id=resolving.id,
    )
    session.add(incident)
    await session.flush()

    # Retention prunes probe runs in bulk (ARCHITECTURE §6.1).
    await session.execute(delete(ProbeRun))

    references = (
        await session.execute(
            select(Incident.opening_probe_run_id, Incident.resolving_probe_run_id).where(
                Incident.id == incident.id
            )
        )
    ).one()
    assert tuple(references) == (None, None)
    assert await _count(session, Incident) == 1
