"""Tests for ``IncidentRepository`` on a real database (ARCHITECTURE §6.4, §9.3)."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from pulseops.db.models import Incident, Monitor
from pulseops.domain.enums import IncidentStatus
from pulseops.repositories.incidents import IncidentRepository, is_open_incident_conflict

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


async def _monitor(session: AsyncSession) -> Monitor:
    monitor = Monitor(name="payments-api", url="https://payments.example.test/health")
    session.add(monitor)
    await session.flush()
    return monitor


def _open(monitor: Monitor, opened_at: datetime = NOW) -> Incident:
    return Incident(monitor_id=monitor.id, title="payments-api is down", opened_at=opened_at)


def _resolved(monitor: Monitor, resolved_at: datetime) -> Incident:
    return Incident(
        monitor_id=monitor.id,
        title="payments-api is down",
        opened_at=resolved_at - timedelta(minutes=10),
        status=IncidentStatus.RESOLVED,
        resolved_at=resolved_at,
    )


async def test_get_open_and_latest_resolved(session: AsyncSession):
    monitor = await _monitor(session)
    repository = IncidentRepository(session)
    assert await repository.get_open(monitor.id) is None
    assert await repository.latest_resolved(monitor.id) is None
    older = await repository.add(_resolved(monitor, NOW - timedelta(hours=2)))
    newer = await repository.add(_resolved(monitor, NOW - timedelta(hours=1)))
    current = await repository.add(_open(monitor))

    assert await repository.get_open(monitor.id) is current
    assert await repository.latest_resolved(monitor.id) is newer
    assert await repository.get(older.id) is older
    assert await repository.get(uuid.uuid4()) is None


async def test_second_open_incident_is_recognised_as_an_i1_conflict(session: AsyncSession):
    monitor = await _monitor(session)
    repository = IncidentRepository(session)
    await repository.add(_open(monitor))

    with pytest.raises(IntegrityError) as exc:
        await repository.add(_open(monitor, NOW + timedelta(minutes=1)))

    assert is_open_incident_conflict(exc.value)


async def test_other_integrity_errors_are_not_i1_conflicts(session: AsyncSession):
    repository = IncidentRepository(session)

    with pytest.raises(IntegrityError) as exc:
        await repository.add(Incident(monitor_id=uuid.uuid4(), title="orphan", opened_at=NOW))

    assert not is_open_incident_conflict(exc.value)


async def test_intervals_overlapping_selects_incidents_touching_the_half_open_window(
    session: AsyncSession,
):
    monitor = await _monitor(session)
    other = Monitor(name="other", url="https://other.example.test/health")
    session.add(other)
    await session.flush()
    repository = IncidentRepository(session)
    start, end = NOW - timedelta(hours=24), NOW

    def resolved(opened: timedelta, resolved: timedelta, owner: Monitor = monitor) -> Incident:
        return Incident(
            monitor_id=owner.id,
            title="down",
            opened_at=NOW - opened,
            status=IncidentStatus.RESOLVED,
            resolved_at=NOW - resolved,
        )

    for incident in (
        resolved(timedelta(hours=30), timedelta(hours=25)),  # resolved before the window
        resolved(timedelta(hours=30), timedelta(hours=24)),  # resolved exactly at start
        resolved(timedelta(hours=30), timedelta(hours=23)),  # straddles start
        resolved(timedelta(hours=5), timedelta(hours=4)),  # fully inside
        resolved(timedelta(hours=5), timedelta(hours=4), other),  # another monitor
        _open(monitor, NOW),  # opened exactly at end, still open
    ):
        await repository.add(incident)

    rows = await repository.intervals_overlapping(monitor.id, start, end)

    assert sorted(rows, key=lambda row: row[0]) == [
        (NOW - timedelta(hours=30), NOW - timedelta(hours=23)),
        (NOW - timedelta(hours=5), NOW - timedelta(hours=4)),
        (NOW, None),
    ]


async def test_intervals_overlapping_excludes_an_incident_opened_after_the_window(
    session: AsyncSession,
):
    monitor = await _monitor(session)
    repository = IncidentRepository(session)
    await repository.add(_open(monitor, NOW + timedelta(seconds=1)))

    assert await repository.intervals_overlapping(monitor.id, NOW - timedelta(hours=1), NOW) == []
