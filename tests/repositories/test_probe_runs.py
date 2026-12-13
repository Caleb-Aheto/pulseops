"""Tests for ``ProbeRunRepository`` on a real database (ARCHITECTURE §6, §8.4)."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from pulseops.db.models import Monitor, ProbeRun
from pulseops.domain.enums import ProbeOutcome, ProbeTrigger
from pulseops.repositories.probe_runs import ProbeRunRepository

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


async def _monitor(session: AsyncSession, name: str = "payments-api") -> Monitor:
    monitor = Monitor(name=name, url=f"https://{name}.example.test/health")
    session.add(monitor)
    await session.flush()
    return monitor


def _run(monitor: Monitor, trigger: ProbeTrigger, started_at: datetime) -> ProbeRun:
    return ProbeRun(
        monitor_id=monitor.id,
        trigger=trigger,
        started_at=started_at,
        finished_at=started_at + timedelta(milliseconds=20),
        duration_ms=20,
        outcome=ProbeOutcome.SUCCESS,
        status_code=200,
    )


async def test_add_flushes_so_the_run_has_an_id(session: AsyncSession):
    monitor = await _monitor(session)

    run = await ProbeRunRepository(session).add(_run(monitor, ProbeTrigger.MANUAL, NOW))

    assert run.id is not None
    assert await session.get(ProbeRun, run.id) is run


async def test_latest_started_at_is_none_without_runs_of_that_trigger(session: AsyncSession):
    monitor = await _monitor(session)
    repository = ProbeRunRepository(session)
    await repository.add(_run(monitor, ProbeTrigger.SCHEDULED, NOW))

    assert await repository.latest_started_at(monitor.id, ProbeTrigger.MANUAL) is None


async def test_latest_started_at_returns_the_newest_run_of_the_trigger_for_the_monitor(
    session: AsyncSession,
):
    monitor, other = await _monitor(session), await _monitor(session, "other")
    repository = ProbeRunRepository(session)
    for run in (
        _run(monitor, ProbeTrigger.MANUAL, NOW - timedelta(minutes=5)),
        _run(monitor, ProbeTrigger.MANUAL, NOW - timedelta(minutes=1)),
        _run(monitor, ProbeTrigger.SCHEDULED, NOW),
        _run(other, ProbeTrigger.MANUAL, NOW + timedelta(minutes=1)),
    ):
        await repository.add(run)

    latest = await repository.latest_started_at(monitor.id, ProbeTrigger.MANUAL)

    assert latest == NOW - timedelta(minutes=1)
    assert latest.tzinfo is not None


async def test_delete_started_before_deletes_only_runs_older_than_the_cutoff(
    session: AsyncSession,
):
    monitor, other = await _monitor(session), await _monitor(session, "other")
    repository = ProbeRunRepository(session)
    old = await repository.add(_run(monitor, ProbeTrigger.SCHEDULED, NOW - timedelta(seconds=1)))
    other_old = await repository.add(_run(other, ProbeTrigger.MANUAL, NOW - timedelta(days=9)))
    at_cutoff = await repository.add(_run(monitor, ProbeTrigger.SCHEDULED, NOW))
    newer = await repository.add(_run(monitor, ProbeTrigger.SCHEDULED, NOW + timedelta(hours=1)))
    old_id, other_old_id = old.id, other_old.id
    session.expunge_all()

    deleted = await repository.delete_started_before(NOW)

    assert deleted == 2
    remaining = (await session.execute(select(ProbeRun.id))).scalars().all()
    assert set(remaining) == {at_cutoff.id, newer.id}
    assert old_id not in remaining
    assert other_old_id not in remaining


async def test_delete_started_before_with_nothing_to_delete_returns_zero(session: AsyncSession):
    monitor = await _monitor(session)
    repository = ProbeRunRepository(session)
    await repository.add(_run(monitor, ProbeTrigger.SCHEDULED, NOW))

    assert await repository.delete_started_before(NOW) == 0
