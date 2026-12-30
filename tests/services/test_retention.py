"""``RetentionService`` on a real database with a frozen clock (ARCHITECTURE §13)."""

import uuid
from collections.abc import Callable
from datetime import datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from tests.conftest import FROZEN_START, FrozenClock

from pulseops.core.config import Settings
from pulseops.core.errors import DatabaseUnavailableError
from pulseops.db.models import (
    AlertDelivery,
    AlertOutbox,
    AuditReport,
    Incident,
    Monitor,
    ProbeRun,
)
from pulseops.domain.enums import (
    AlertDeliveryStatus,
    AlertEvent,
    AuditStatus,
    IncidentStatus,
    LogFormat,
    ProbeOutcome,
    Severity,
)
from pulseops.repositories.audit_reports import AuditReportRepository
from pulseops.services import retention
from pulseops.services.retention import PRUNE_PAUSE_SECONDS, RetentionService

RETENTION_DAYS = 30
CUTOFF = FROZEN_START - timedelta(days=RETENTION_DAYS)

type SessionFactory = async_sessionmaker[AsyncSession]


AUDIT_RETENTION_DAYS = 7
AUDIT_CUTOFF = FROZEN_START - timedelta(days=AUDIT_RETENTION_DAYS)


class FakeSleep:
    """Records the pauses between batches instead of waiting; may run ``then`` at each."""

    def __init__(self) -> None:
        self.pauses: list[float] = []
        self.then: Callable[[], None] = lambda: None

    async def __call__(self, seconds: float) -> None:
        self.pauses.append(seconds)
        self.then()


@pytest.fixture
def fake_sleep() -> FakeSleep:
    return FakeSleep()


@pytest.fixture
def service(
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    settings: Settings,
    fake_sleep: FakeSleep,
) -> RetentionService:
    return RetentionService(
        session_factory,
        frozen_clock,
        settings.model_copy(
            update={
                "retention_days": RETENTION_DAYS,
                "audit_retention_days": AUDIT_RETENTION_DAYS,
            }
        ),
        sleep=fake_sleep,
    )


def _run(monitor_id: uuid.UUID, started_at: datetime) -> ProbeRun:
    return ProbeRun(
        monitor_id=monitor_id,
        started_at=started_at,
        finished_at=started_at + timedelta(milliseconds=20),
        duration_ms=20,
        outcome=ProbeOutcome.FAILURE,
        status_code=500,
    )


async def _ids(session_factory: SessionFactory) -> set[uuid.UUID]:
    async with session_factory() as session:
        return set((await session.execute(select(ProbeRun.id))).scalars())


async def test_prune_deletes_only_runs_older_than_the_cutoff_and_nulls_incident_links(
    service: RetentionService,
    session_factory: SessionFactory,
    caplog: pytest.LogCaptureFixture,
):
    async with session_factory() as session, session.begin():
        monitor = Monitor(name="payments-api", url="https://payments.example.test/health")
        session.add(monitor)
        await session.flush()
        old = _run(monitor.id, CUTOFF - timedelta(seconds=1))
        much_older = _run(monitor.id, CUTOFF - timedelta(days=90))
        at_cutoff = _run(monitor.id, CUTOFF)
        recent = _run(monitor.id, FROZEN_START - timedelta(minutes=1))
        session.add_all([old, much_older, at_cutoff, recent])
        await session.flush()
        incident = Incident(
            monitor_id=monitor.id,
            status=IncidentStatus.RESOLVED,
            title="payments-api is down",
            opened_at=old.started_at,
            resolved_at=recent.started_at,
            opening_probe_run_id=old.id,
            resolving_probe_run_id=recent.id,
        )
        session.add(incident)
    caplog.set_level("INFO", logger="pulseops.services.retention")

    deleted = await service.prune()

    assert deleted == 2
    assert await _ids(session_factory) == {at_cutoff.id, recent.id}
    async with session_factory() as session:
        kept = await session.get(Incident, incident.id)
        assert kept is not None
        assert kept.opening_probe_run_id is None
        assert kept.resolving_probe_run_id == recent.id
    [record] = [r for r in caplog.records if getattr(r, "event", None) == "retention.pruned"]
    assert record.pulseops_fields == {
        "deleted": 2,
        "alert_deliveries_deleted": 0,
        "cutoff": CUTOFF,
        "retention_days": RETENTION_DAYS,
    }


async def test_prune_moves_its_cutoff_with_the_clock(
    service: RetentionService, session_factory: SessionFactory, frozen_clock: FrozenClock
):
    async with session_factory() as session, session.begin():
        monitor = Monitor(name="payments-api", url="https://payments.example.test/health")
        session.add(monitor)
        await session.flush()
        run = _run(monitor.id, FROZEN_START)
        session.add(run)

    assert await service.prune() == 0
    frozen_clock.advance(timedelta(days=RETENTION_DAYS).total_seconds())
    assert await service.prune() == 0  # exactly at the cutoff: kept
    frozen_clock.advance(1)
    assert await service.prune() == 1
    assert await _ids(session_factory) == set()


def _delivery(created_at: datetime, monitor_id: uuid.UUID | None = None) -> AlertDelivery:
    return AlertDelivery(
        event_type=AlertEvent.INCIDENT_OPENED,
        severity=Severity.CRITICAL,
        title="payments-api is down: status_mismatch",
        monitor_id=monitor_id,
        monitor_name="payments-api",
        status=AlertDeliveryStatus.FAILED,
        attempts=3,
        http_status=503,
        error_summary="HTTP 503 Service Unavailable",
        created_at=created_at,
        completed_at=created_at + timedelta(seconds=3),
    )


async def test_prune_deletes_alert_deliveries_older_than_the_cutoff(
    service: RetentionService,
    session_factory: SessionFactory,
    caplog: pytest.LogCaptureFixture,
):
    async with session_factory() as session, session.begin():
        monitor = Monitor(name="payments-api", url="https://payments.example.test/health")
        session.add(monitor)
        await session.flush()
        old = _delivery(CUTOFF - timedelta(seconds=1), monitor.id)
        much_older = _delivery(CUTOFF - timedelta(days=400))
        at_cutoff = _delivery(CUTOFF, monitor.id)
        recent = _delivery(FROZEN_START - timedelta(minutes=1))
        session.add_all([old, much_older, at_cutoff, recent])
    caplog.set_level("INFO", logger="pulseops.services.retention")

    assert await service.prune() == 0  # no probe runs to delete

    async with session_factory() as session:
        kept = set((await session.execute(select(AlertDelivery.id))).scalars())
    assert kept == {at_cutoff.id, recent.id}
    [record] = [r for r in caplog.records if getattr(r, "event", None) == "retention.pruned"]
    assert record.pulseops_fields["alert_deliveries_deleted"] == 2


async def test_prune_never_deletes_an_alert_that_still_waits(
    service: RetentionService, session_factory: SessionFactory
):
    long_ago = CUTOFF - timedelta(days=400)
    async with session_factory() as session, session.begin():
        waiting = AlertOutbox(
            event_type=AlertEvent.INCIDENT_OPENED,
            severity=Severity.CRITICAL,
            title="payments-api is down: status_mismatch",
            payload={},
            attempts=4,
            next_attempt_at=long_ago,
            created_at=long_ago,
        )
        session.add(waiting)

    await service.prune()

    async with session_factory() as session:
        assert (await session.execute(select(AlertOutbox.id))).scalars().all() == [waiting.id]


# --- audit reports and batches (ADR-17) -------------------------------------------------------


def _report(created_at: datetime, status: AuditStatus = AuditStatus.COMPLETED) -> AuditReport:
    return AuditReport(
        source_name="access.log",
        source_sha256="",
        source_bytes=0,
        log_format=LogFormat.JSONL,
        status=status,
        created_at=created_at,
    )


async def _report_ids(session_factory: SessionFactory) -> set[uuid.UUID]:
    async with session_factory() as session:
        return set((await session.execute(select(AuditReport.id))).scalars())


async def _add(session_factory: SessionFactory, *rows: AuditReport | AlertDelivery) -> None:
    async with session_factory() as session, session.begin():
        session.add_all(rows)


async def test_audit_reports_have_their_own_cutoff_and_go_whatever_their_status(
    service: RetentionService,
    session_factory: SessionFactory,
    caplog: pytest.LogCaptureFixture,
):
    old = [_report(AUDIT_CUTOFF - timedelta(seconds=1), status) for status in AuditStatus]
    at_cutoff, recent = _report(AUDIT_CUTOFF), _report(FROZEN_START)
    await _add(session_factory, *old, at_cutoff, recent)
    caplog.set_level("INFO", logger="pulseops.services.retention")

    await service.prune()  # the probe history's job leaves audits alone
    assert len(await _report_ids(session_factory)) == len(old) + 2

    assert await service.prune_audit_reports() == len(old)

    assert await _report_ids(session_factory) == {at_cutoff.id, recent.id}
    [record] = [r for r in caplog.records if getattr(r, "event", None) == "retention.audits_pruned"]
    assert record.pulseops_fields == {
        "deleted": len(old),
        "cutoff": AUDIT_CUTOFF,
        "audit_retention_days": AUDIT_RETENTION_DAYS,
    }


async def test_a_backlog_goes_in_batches_with_a_pause_after_each(
    service: RetentionService,
    session_factory: SessionFactory,
    fake_sleep: FakeSleep,
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(retention, "PRUNE_BATCH_ROWS", 2)
    old = [CUTOFF - timedelta(days=1 + index) for index in range(5)]
    async with session_factory() as session, session.begin():
        monitors = [Monitor(name=name, url=f"https://{name}.example.test/") for name in ("a", "b")]
        session.add_all(monitors)
        await session.flush()
        session.add_all([_run(monitor.id, at) for monitor in monitors for at in old])
        session.add_all([_delivery(at) for at in old])
        session.add_all([_report(at) for at in old])

    assert await service.prune() == 10

    # 5 rows of each monitor, then 5 deliveries: batches of 2, 2 and 1.
    assert fake_sleep.pauses == [PRUNE_PAUSE_SECONDS] * 9
    assert await _ids(session_factory) == set()
    async with session_factory() as session:
        assert (await session.execute(select(AlertDelivery.id))).first() is None
    assert await service.prune_audit_reports() == 5
    assert await _report_ids(session_factory) == set()


async def test_batches_deleted_before_a_failure_stay_deleted(
    service: RetentionService, session_factory: SessionFactory, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setattr(retention, "PRUNE_BATCH_ROWS", 2)
    rows = [_report(AUDIT_CUTOFF - timedelta(days=1 + index)) for index in range(5)]
    await _add(session_factory, *rows)
    delete = AuditReportRepository.delete_created_before
    calls = 0

    async def fails_the_second_time(
        self: AuditReportRepository, cutoff: datetime, *, limit: int
    ) -> int:
        nonlocal calls
        calls += 1
        deleted = await delete(self, cutoff, limit=limit)
        if calls == 2:
            raise DatabaseUnavailableError("database is locked")
        return deleted

    monkeypatch.setattr(AuditReportRepository, "delete_created_before", fails_the_second_time)
    with pytest.raises(DatabaseUnavailableError):
        await service.prune_audit_reports()

    # Oldest first: the first batch is committed, the failed one rolled back.
    assert await _report_ids(session_factory) == {row.id for row in rows[:3]}
    assert await service.prune_audit_reports() == 3


async def test_stop_ends_the_prune_between_two_batches(
    service: RetentionService,
    session_factory: SessionFactory,
    fake_sleep: FakeSleep,
    monkeypatch: pytest.MonkeyPatch,
):
    monkeypatch.setattr(retention, "PRUNE_BATCH_ROWS", 2)
    await _add(
        session_factory, *(_report(AUDIT_CUTOFF - timedelta(days=1 + index)) for index in range(5))
    )
    fake_sleep.then = service.stop

    assert await service.prune_audit_reports() == 2

    assert len(await _report_ids(session_factory)) == 3
    assert await service.prune() == 0
    assert len(fake_sleep.pauses) == 1
