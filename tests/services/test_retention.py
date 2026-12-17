"""``RetentionService`` on a real database with a frozen clock (ARCHITECTURE §13)."""

import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from tests.conftest import FROZEN_START, FrozenClock

from pulseops.core.config import Settings
from pulseops.db.models import AlertDelivery, Incident, Monitor, ProbeRun
from pulseops.domain.enums import (
    AlertDeliveryStatus,
    AlertEvent,
    IncidentStatus,
    ProbeOutcome,
    Severity,
)
from pulseops.services.retention import RetentionService

RETENTION_DAYS = 30
CUTOFF = FROZEN_START - timedelta(days=RETENTION_DAYS)

type SessionFactory = async_sessionmaker[AsyncSession]


@pytest.fixture
def service(
    session_factory: SessionFactory, frozen_clock: FrozenClock, settings: Settings
) -> RetentionService:
    return RetentionService(
        session_factory,
        frozen_clock,
        settings.model_copy(update={"retention_days": RETENTION_DAYS}),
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
