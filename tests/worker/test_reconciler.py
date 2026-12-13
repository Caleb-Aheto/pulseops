"""``Reconciler.sync`` against a scheduler started with ``paused=True`` (ARCHITECTURE §8.4).

The monitors and probe services are real, on a real database. ``reset_streaks`` is wrapped by
a spy that records each call and then runs the real method.
"""

import random
import uuid
from datetime import timedelta

import pytest
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from tests.conftest import FROZEN_START, FrozenClock
from tests.worker.conftest import SEED, create_monitor, log_records

from pulseops.core.errors import NotFoundError
from pulseops.db.models import Monitor
from pulseops.domain.enums import MonitorStatus
from pulseops.schemas.monitors import MonitorRead, MonitorUpdate
from pulseops.services.monitors import MonitorService
from pulseops.services.probing import ProbeService
from pulseops.worker.reconciler import Reconciler, ReconcileSummary
from pulseops.worker.scheduler import JobGuard, add_interval_job, probe_job_id

type SessionFactory = async_sessionmaker[AsyncSession]


@pytest.fixture
def reset_calls(probes: ProbeService, monkeypatch: pytest.MonkeyPatch) -> list[uuid.UUID]:
    """Record every ``reset_streaks`` call, then run the real method."""
    calls: list[uuid.UUID] = []
    real_reset = probes.reset_streaks

    async def spy(monitor_id: uuid.UUID) -> MonitorRead:
        calls.append(monitor_id)
        return await real_reset(monitor_id)

    monkeypatch.setattr(probes, "reset_streaks", spy)
    return calls


@pytest.fixture
def reconciler(
    scheduler: AsyncIOScheduler,
    monitors: MonitorService,
    probes: ProbeService,
    guard: JobGuard,
    frozen_clock: FrozenClock,
    rng: random.Random,
) -> Reconciler:
    return Reconciler(scheduler, monitors, probes, guard, frozen_clock, rng)


def _probe_jobs(scheduler: AsyncIOScheduler) -> set[str]:
    return {job.id for job in scheduler.get_jobs() if job.id.startswith("probe:")}


# --- add -----------------------------------------------------------------------------------


async def test_sync_adds_a_job_per_enabled_monitor_with_a_seeded_first_run(
    reconciler: Reconciler,
    scheduler: AsyncIOScheduler,
    monitors: MonitorService,
    reset_calls: list[uuid.UUID],
):
    hourly = await create_monitor(monitors, "hourly", interval_seconds=3600)
    fast = await create_monitor(monitors, "fast", interval_seconds=12, timeout_seconds=5.0)
    await create_monitor(monitors, "paused", enabled=False)

    summary = await reconciler.sync()

    assert summary == ReconcileSummary(added=frozenset({hourly.id, fast.id}))
    assert _probe_jobs(scheduler) == {probe_job_id(hourly.id), probe_job_id(fast.id)}
    # Jobs are added in monitor-id order, each drawing uniform(0, min(interval, 30)).
    expected_rng = random.Random(SEED)
    for monitor in sorted([hourly, fast], key=lambda monitor: monitor.id):
        delay = expected_rng.uniform(0, min(monitor.interval_seconds, 30))
        job = scheduler.get_job(probe_job_id(monitor.id))
        assert job.next_run_time == FROZEN_START + timedelta(seconds=delay)
    assert sorted(reset_calls) == sorted([hourly.id, fast.id])


async def test_sync_resets_streaks_of_an_added_monitor(
    reconciler: Reconciler,
    monitors: MonitorService,
    session_factory: SessionFactory,
    reset_calls: list[uuid.UUID],
):
    monitor = await create_monitor(monitors, "payments-api")
    async with session_factory() as session, session.begin():
        await session.execute(
            update(Monitor)
            .where(Monitor.id == monitor.id)
            .values(status=MonitorStatus.UP, consecutive_successes=7)
        )

    await reconciler.sync()

    assert reset_calls == [monitor.id]
    reset = await monitors.get(monitor.id)
    assert (reset.status, reset.consecutive_successes, reset.consecutive_failures) == (
        MonitorStatus.UNKNOWN,
        0,
        0,
    )


@pytest.mark.parametrize("interval", [10, 15, 59, 60, 61, 3600, 86400])
async def test_probe_job_options_follow_section_8_4(
    reconciler: Reconciler, scheduler: AsyncIOScheduler, monitors: MonitorService, interval: int
):
    monitor = await create_monitor(
        monitors, "payments-api", interval_seconds=interval, timeout_seconds=5.0
    )

    await reconciler.sync()

    job = scheduler.get_job(probe_job_id(monitor.id))
    assert job.max_instances == 1
    assert job.coalesce is True
    assert job.misfire_grace_time == max(1, interval // 2)
    assert job.trigger.jitter == min(5, interval // 10)
    assert job.trigger.interval == timedelta(seconds=interval)


# --- remove --------------------------------------------------------------------------------


async def test_sync_removes_the_job_of_a_deleted_monitor(
    reconciler: Reconciler,
    scheduler: AsyncIOScheduler,
    monitors: MonitorService,
    reset_calls: list[uuid.UUID],
):
    kept = await create_monitor(monitors, "kept")
    deleted = await create_monitor(monitors, "deleted")
    await reconciler.sync()
    await monitors.delete(deleted.id)

    summary = await reconciler.sync()

    assert summary == ReconcileSummary(removed=frozenset({deleted.id}))
    assert _probe_jobs(scheduler) == {probe_job_id(kept.id)}
    assert sorted(reset_calls) == sorted([kept.id, deleted.id])  # no reset on removal


async def test_sync_removes_the_job_of_a_paused_monitor(
    reconciler: Reconciler,
    scheduler: AsyncIOScheduler,
    monitors: MonitorService,
    reset_calls: list[uuid.UUID],
):
    kept = await create_monitor(monitors, "kept")
    paused = await create_monitor(monitors, "paused")
    await reconciler.sync()
    await monitors.pause(paused.id)

    summary = await reconciler.sync()

    assert summary == ReconcileSummary(removed=frozenset({paused.id}))
    assert _probe_jobs(scheduler) == {probe_job_id(kept.id)}
    assert len(reset_calls) == 2


async def test_resuming_re_adds_the_job_and_resets_streaks_once_per_re_add(
    reconciler: Reconciler,
    scheduler: AsyncIOScheduler,
    monitors: MonitorService,
    reset_calls: list[uuid.UUID],
):
    monitor = await create_monitor(monitors, "payments-api")
    await reconciler.sync()  # add: reset #1
    await monitors.pause(monitor.id)
    await reconciler.sync()  # remove: no reset
    await monitors.resume(monitor.id)

    summary = await reconciler.sync()  # re-add: reset #2
    await reconciler.sync()  # unchanged: no reset

    assert summary == ReconcileSummary(added=frozenset({monitor.id}))
    assert _probe_jobs(scheduler) == {probe_job_id(monitor.id)}
    assert reset_calls == [monitor.id, monitor.id]


# --- reschedule and no-op ------------------------------------------------------------------


async def test_sync_reschedules_a_job_whose_interval_changed_without_resetting_streaks(
    reconciler: Reconciler,
    scheduler: AsyncIOScheduler,
    monitors: MonitorService,
    frozen_clock: FrozenClock,
    reset_calls: list[uuid.UUID],
):
    monitor = await create_monitor(monitors, "payments-api", interval_seconds=60)
    await reconciler.sync()
    await monitors.update(monitor.id, MonitorUpdate(interval_seconds=300))
    now = frozen_clock.advance(5)

    summary = await reconciler.sync()

    assert summary == ReconcileSummary(rescheduled=frozenset({monitor.id}))
    job = scheduler.get_job(probe_job_id(monitor.id))
    assert job.trigger.interval == timedelta(seconds=300)
    assert job.trigger.jitter == 5
    assert job.misfire_grace_time == 150
    assert job.next_run_time == now + timedelta(seconds=300)
    assert reset_calls == [monitor.id]


async def test_sync_is_a_no_op_when_nothing_changed(
    reconciler: Reconciler,
    scheduler: AsyncIOScheduler,
    monitors: MonitorService,
    reset_calls: list[uuid.UUID],
    caplog: pytest.LogCaptureFixture,
):
    await create_monitor(monitors, "a")
    await create_monitor(monitors, "b", interval_seconds=120)
    await reconciler.sync()
    before = {job.id: (job.next_run_time, job.trigger.interval) for job in scheduler.get_jobs()}
    caplog.set_level("DEBUG", logger="pulseops.worker.reconciler")
    caplog.clear()

    summary = await reconciler.sync()

    assert summary == ReconcileSummary()
    assert not summary.changed
    after = {job.id: (job.next_run_time, job.trigger.interval) for job in scheduler.get_jobs()}
    assert after == before
    assert len(reset_calls) == 2
    [record] = [r for r in caplog.records if getattr(r, "event", None) == "worker.reconciled"]
    assert record.levelname == "DEBUG"
    assert record.pulseops_fields == {"added": 0, "removed": 0, "rescheduled": 0, "jobs": 2}


async def test_sync_logs_its_changes_at_info(
    reconciler: Reconciler, monitors: MonitorService, caplog: pytest.LogCaptureFixture
):
    await create_monitor(monitors, "a")
    caplog.set_level("INFO", logger="pulseops.worker.reconciler")

    await reconciler.sync()

    assert log_records(caplog, "worker.reconciled") == [
        {"added": 1, "removed": 0, "rescheduled": 0, "jobs": 1}
    ]


async def test_sync_leaves_jobs_that_are_not_probe_jobs_alone(
    reconciler: Reconciler, scheduler: AsyncIOScheduler, guard: JobGuard
):
    for job_id in ("reconcile", "probe:not-a-uuid"):
        add_interval_job(
            scheduler,
            job_id,
            guard.wrap(job_id, reconciler.sync),
            interval=timedelta(seconds=15),
            first_run=FROZEN_START,
        )

    summary = await reconciler.sync()

    assert summary == ReconcileSummary()
    assert {job.id for job in scheduler.get_jobs()} == {"reconcile", "probe:not-a-uuid"}


async def test_a_monitor_deleted_before_its_streak_reset_gets_no_job(
    reconciler: Reconciler,
    scheduler: AsyncIOScheduler,
    monitors: MonitorService,
    probes: ProbeService,
    monkeypatch: pytest.MonkeyPatch,
):
    kept = await create_monitor(monitors, "kept")
    racing = await create_monitor(monitors, "racing")
    real_reset = probes.reset_streaks

    async def delete_first(monitor_id: uuid.UUID) -> MonitorRead:
        if monitor_id == racing.id:
            await monitors.delete(racing.id)  # deleted by another process meanwhile
        return await real_reset(monitor_id)

    monkeypatch.setattr(probes, "reset_streaks", delete_first)

    summary = await reconciler.sync()

    assert summary == ReconcileSummary(added=frozenset({kept.id}))
    assert _probe_jobs(scheduler) == {probe_job_id(kept.id)}
    with pytest.raises(NotFoundError):
        await monitors.get(racing.id)
