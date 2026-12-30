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

    assert await repository.delete_started_before(monitor.id, NOW, limit=10) == 1
    assert await repository.delete_started_before(other.id, NOW, limit=10) == 1

    remaining = (await session.execute(select(ProbeRun.id))).scalars().all()
    assert set(remaining) == {at_cutoff.id, newer.id}
    assert old_id not in remaining
    assert other_old_id not in remaining


async def test_delete_started_before_with_nothing_to_delete_returns_zero(session: AsyncSession):
    monitor = await _monitor(session)
    repository = ProbeRunRepository(session)
    await repository.add(_run(monitor, ProbeTrigger.SCHEDULED, NOW))

    assert await repository.delete_started_before(monitor.id, NOW, limit=10) == 0


async def test_latest_returns_the_monitors_runs_newest_first_up_to_the_limit(
    session: AsyncSession,
):
    monitor, other = await _monitor(session), await _monitor(session, "other")
    repository = ProbeRunRepository(session)
    runs = [
        await repository.add(_run(monitor, trigger, NOW - timedelta(minutes=minutes)))
        for minutes, trigger in [
            (3, ProbeTrigger.SCHEDULED),
            (1, ProbeTrigger.MANUAL),
            (2, ProbeTrigger.SCHEDULED),
        ]
    ]
    other_run = await repository.add(_run(other, ProbeTrigger.SCHEDULED, NOW))

    latest = await repository.latest(monitor.id, 2)

    assert list(latest) == [runs[1], runs[2]]
    assert list(await repository.latest(other.id, 10)) == [other_run]
    assert list(await repository.latest(monitor.id, 10)) == [runs[1], runs[2], runs[0]]


async def test_outcomes_between_is_half_open_and_filters_monitor_and_trigger(
    session: AsyncSession,
):
    monitor, other = await _monitor(session), await _monitor(session, "other")
    repository = ProbeRunRepository(session)
    start, end = NOW - timedelta(hours=1), NOW
    failed = _run(monitor, ProbeTrigger.SCHEDULED, NOW - timedelta(minutes=30))
    failed.outcome, failed.duration_ms = ProbeOutcome.TIMEOUT, 10_000
    for run in (
        _run(monitor, ProbeTrigger.SCHEDULED, start),  # on the open lower bound: excluded
        _run(monitor, ProbeTrigger.SCHEDULED, start + timedelta(microseconds=1)),
        failed,
        _run(monitor, ProbeTrigger.SCHEDULED, end),  # on the closed upper bound: included
        _run(monitor, ProbeTrigger.SCHEDULED, end + timedelta(microseconds=1)),
        _run(monitor, ProbeTrigger.MANUAL, NOW - timedelta(minutes=10)),
        _run(other, ProbeTrigger.SCHEDULED, NOW - timedelta(minutes=10)),
    ):
        await repository.add(run)

    rows = await repository.outcomes_between(monitor.id, start, end, ProbeTrigger.SCHEDULED)

    assert sorted(rows) == sorted(
        [
            (ProbeOutcome.SUCCESS, 20),
            (ProbeOutcome.TIMEOUT, 10_000),
            (ProbeOutcome.SUCCESS, 20),
        ]
    )
    assert all(isinstance(outcome, ProbeOutcome) for outcome, _ in rows)


# --- list: probe history with filters (§10 row 11) --------------------------------------------


async def _history(session: AsyncSession) -> tuple[Monitor, list[ProbeRun]]:
    """Four runs of one monitor a minute apart (oldest first) and one run of another monitor."""
    monitor = await _monitor(session)
    other = await _monitor(session, "other")
    runs = [
        _run(monitor, ProbeTrigger.SCHEDULED, NOW - timedelta(minutes=3)),
        _run(monitor, ProbeTrigger.MANUAL, NOW - timedelta(minutes=2)),
        _run(monitor, ProbeTrigger.SCHEDULED, NOW - timedelta(minutes=1)),
        _run(monitor, ProbeTrigger.SCHEDULED, NOW),
    ]
    runs[2].outcome = ProbeOutcome.TIMEOUT
    session.add_all([*runs, _run(other, ProbeTrigger.SCHEDULED, NOW)])
    await session.flush()
    return monitor, runs


async def test_list_returns_the_monitors_runs_newest_first_with_the_total(session: AsyncSession):
    monitor, runs = await _history(session)

    page, total = await ProbeRunRepository(session).list(monitor.id, limit=2, offset=1)

    assert total == 4
    assert list(page) == [runs[2], runs[1]]


async def test_list_bounds_started_at_with_since_inclusive_and_until_exclusive(
    session: AsyncSession,
):
    monitor, runs = await _history(session)

    page, total = await ProbeRunRepository(session).list(
        monitor.id, since=runs[1].started_at, until=runs[3].started_at, limit=50, offset=0
    )

    assert total == 2
    assert list(page) == [runs[2], runs[1]]


async def test_list_filters_by_outcome_and_trigger(session: AsyncSession):
    monitor, runs = await _history(session)
    repository = ProbeRunRepository(session)

    timeouts, timeout_total = await repository.list(
        monitor.id, outcome=ProbeOutcome.TIMEOUT, limit=50, offset=0
    )
    manual, manual_total = await repository.list(
        monitor.id, trigger=ProbeTrigger.MANUAL, limit=50, offset=0
    )

    assert (list(timeouts), timeout_total) == ([runs[2]], 1)
    assert (list(manual), manual_total) == ([runs[1]], 1)
