"""Tests for ``MonitorRepository`` on a real database (ARCHITECTURE §6, §9.3)."""

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from pulseops.core.errors import ConflictError
from pulseops.db.models import Incident, Monitor, ProbeRun
from pulseops.domain.enums import MonitorStatus, ProbeOutcome
from pulseops.repositories.monitors import MonitorRepository

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def _monitor(name: str, **values: object) -> Monitor:
    return Monitor(name=name, url=f"https://{name}.example.test/health", **values)


async def _seed(session: AsyncSession, *monitors: Monitor) -> MonitorRepository:
    repository = MonitorRepository(session)
    for monitor in monitors:
        await repository.add(monitor)
    return repository


async def test_add_then_get_and_get_by_name(session: AsyncSession):
    repository = await _seed(session, _monitor("payments-api"))
    added = await repository.get_by_name("payments-api")

    assert added is not None
    assert await repository.get(added.id) is added
    assert await repository.get_by_name("missing") is None


async def test_get_returns_none_for_an_unknown_id(session: AsyncSession):
    repository = MonitorRepository(session)

    assert await repository.get(uuid.uuid4()) is None


async def test_add_translates_a_duplicate_name_into_a_conflict(session: AsyncSession):
    repository = await _seed(session, _monitor("payments-api"))

    with pytest.raises(ConflictError) as exc:
        await repository.add(_monitor("payments-api"))

    assert exc.value.code == "monitor_name_taken"
    assert exc.value.exit_code == 4
    assert isinstance(exc.value.__cause__, IntegrityError)


async def test_flush_reraises_an_integrity_error_on_another_constraint(session: AsyncSession):
    repository = MonitorRepository(session)

    with pytest.raises(IntegrityError):
        await repository.add(_monitor("too-fast", interval_seconds=5, timeout_seconds=1))


async def test_list_orders_by_name_and_counts_every_match(session: AsyncSession):
    repository = await _seed(
        session, _monitor("charlie"), _monitor("alpha"), _monitor("bravo"), _monitor("delta")
    )

    page, total = await repository.list(limit=2, offset=1)

    assert [monitor.name for monitor in page] == ["bravo", "charlie"]
    assert total == 4


async def test_list_past_the_end_is_empty_but_keeps_the_total(session: AsyncSession):
    repository = await _seed(session, _monitor("alpha"))

    page, total = await repository.list(limit=10, offset=5)

    assert list(page) == []
    assert total == 1


async def test_list_filters_by_enabled_and_status(session: AsyncSession):
    repository = await _seed(
        session,
        _monitor("alpha", enabled=False),
        _monitor("bravo", status=MonitorStatus.DOWN),
        _monitor("charlie", enabled=False, status=MonitorStatus.DOWN),
        _monitor("delta"),
    )

    paused, paused_total = await repository.list(enabled=False, limit=50, offset=0)
    down, down_total = await repository.list(status=MonitorStatus.DOWN, limit=50, offset=0)
    both, both_total = await repository.list(
        enabled=False, status=MonitorStatus.DOWN, limit=50, offset=0
    )

    assert ([m.name for m in paused], paused_total) == (["alpha", "charlie"], 2)
    assert ([m.name for m in down], down_total) == (["bravo", "charlie"], 2)
    assert ([m.name for m in both], both_total) == (["charlie"], 1)


async def test_delete_cascades_to_probe_runs_and_incidents(session: AsyncSession):
    monitor = _monitor("payments-api")
    repository = await _seed(session, monitor)
    session.add_all(
        [
            ProbeRun(
                monitor_id=monitor.id,
                started_at=NOW,
                finished_at=NOW + timedelta(milliseconds=50),
                duration_ms=50,
                outcome=ProbeOutcome.FAILURE,
            ),
            Incident(monitor_id=monitor.id, title="payments-api is down", opened_at=NOW),
        ]
    )
    await session.flush()

    await repository.delete(monitor)
    session.expunge_all()

    assert await repository.get(monitor.id) is None
    for model in (ProbeRun, Incident):
        count = await session.execute(select(func.count()).select_from(model))
        assert count.scalar_one() == 0


async def test_get_for_update_rereads_the_row_and_returns_none_when_missing(
    session: AsyncSession,
):
    repository = await _seed(session, _monitor("payments-api"))
    monitor = await repository.get_by_name("payments-api")
    assert monitor is not None
    # Change the row behind the identity map's back: the in-memory object is now stale.
    await session.execute(
        update(Monitor)
        .where(Monitor.id == monitor.id)
        .values(consecutive_failures=9)
        .execution_options(synchronize_session=False)
    )
    assert monitor.consecutive_failures == 0

    locked = await repository.get_for_update(monitor.id)

    assert locked is monitor
    assert locked.consecutive_failures == 9
    assert await repository.get_for_update(uuid.uuid4()) is None


async def test_enabled_schedules_lists_enabled_monitors_with_their_interval_ordered_by_id(
    session: AsyncSession,
):
    repository = await _seed(
        session,
        _monitor("a", interval_seconds=60),
        _monitor("b", interval_seconds=10, timeout_seconds=5.0),
        _monitor("paused", enabled=False),
    )
    by_name = {name: (await repository.get_by_name(name)) for name in ("a", "b", "paused")}

    schedules = await repository.enabled_schedules()

    assert schedules == sorted([(by_name["a"].id, 60), (by_name["b"].id, 10)])


async def test_enabled_schedules_is_empty_without_enabled_monitors(session: AsyncSession):
    repository = await _seed(session, _monitor("paused", enabled=False))

    assert await repository.enabled_schedules() == []
