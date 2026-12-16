"""Scheduler construction, job options and the error-isolating ``JobGuard`` (§8.4, §9.3)."""

import asyncio
import logging
import uuid
from datetime import UTC, timedelta

import pytest
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.date import DateTrigger
from tests.conftest import FROZEN_START
from tests.worker.conftest import log_records

from pulseops.worker.scheduler import (
    JobGuard,
    add_interval_job,
    build_scheduler,
    first_run_delay_bound,
    jitter_seconds,
    misfire_grace_seconds,
    monitor_id_of,
    probe_job_id,
    trigger_interval_seconds,
    watch_job_id,
)


async def _noop() -> None:
    return None


async def test_build_scheduler_uses_utc_and_non_overlapping_coalescing_job_defaults():
    scheduler = build_scheduler()
    scheduler.start(paused=True)
    try:
        job = scheduler.add_job(_noop, "interval", seconds=60, id="defaults")

        assert scheduler.timezone == UTC
        assert job.max_instances == 1
        assert job.coalesce is True
    finally:
        scheduler.shutdown(wait=False)
        await asyncio.sleep(0)  # a yield, not a delay: lets the queued shutdown run


def test_probe_job_ids_round_trip_and_other_jobs_have_no_monitor():
    monitor_id = uuid.uuid4()

    assert probe_job_id(monitor_id) == f"probe:{monitor_id}"
    assert monitor_id_of(probe_job_id(monitor_id)) == monitor_id
    assert monitor_id_of("reconcile") is None
    assert monitor_id_of("probe:not-a-uuid") is None


def test_watch_job_ids_are_numbered_and_never_mistaken_for_probe_jobs():
    assert watch_job_id(0) == "watch:0"
    assert watch_job_id(12) == "watch:12"
    assert monitor_id_of(watch_job_id(0)) is None


@pytest.mark.parametrize(
    ("interval", "misfire", "jitter", "first_run_bound"),
    [
        (10, 5, 1, 10),
        (11, 5, 1, 11),
        (45, 22, 4, 30),
        (60, 30, 5, 30),
        (3600, 1800, 5, 30),
        (86400, 43200, 5, 30),
    ],
)
def test_job_option_formulas_follow_section_8_4(
    interval: int, misfire: int, jitter: int, first_run_bound: int
):
    assert misfire_grace_seconds(interval) == misfire == max(1, interval // 2)
    assert jitter_seconds(interval) == jitter == min(5, interval // 10)
    assert first_run_delay_bound(interval) == first_run_bound == min(interval, 30)


def test_misfire_grace_is_at_least_one_second():
    assert misfire_grace_seconds(1) == 1


async def test_add_interval_job_sets_first_run_interval_and_misfire_grace(
    scheduler: AsyncIOScheduler,
):
    first_run = FROZEN_START + timedelta(seconds=7)

    add_interval_job(
        scheduler, "every-minute", _noop, interval=timedelta(minutes=1), first_run=first_run
    )

    job = scheduler.get_job("every-minute")
    assert job.next_run_time == first_run
    assert trigger_interval_seconds(job.trigger) == 60
    assert job.trigger.jitter is None
    assert job.misfire_grace_time == 30


def test_trigger_interval_seconds_is_none_for_other_triggers():
    assert trigger_interval_seconds(DateTrigger(FROZEN_START)) is None


async def test_guard_logs_a_failing_body_as_worker_job_error_and_returns(
    caplog: pytest.LogCaptureFixture,
):
    guard = JobGuard()
    monitor_id = str(uuid.uuid4())

    async def explode() -> None:
        msg = "boom"
        raise RuntimeError(msg)

    await guard.wrap("probe", explode, monitor_id=monitor_id)()

    assert log_records(caplog, "worker.job_error") == [{"job": "probe", "monitor_id": monitor_id}]
    [record] = [r for r in caplog.records if getattr(r, "event", None) == "worker.job_error"]
    assert record.levelno == logging.ERROR
    assert record.exc_info is not None
    assert isinstance(record.exc_info[1], RuntimeError)
    assert guard.running == 0


async def test_guard_lets_cancellation_propagate(caplog: pytest.LogCaptureFixture):
    guard = JobGuard()

    async def cancelled() -> None:
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        await guard.wrap("probe", cancelled)()

    assert log_records(caplog, "worker.job_error") == []
    assert guard.running == 0


async def test_guard_tracks_running_jobs_and_drain_waits_for_them():
    guard = JobGuard()
    started, release = asyncio.Event(), asyncio.Event()
    finished: list[str] = []

    async def body() -> None:
        started.set()
        await release.wait()
        finished.append("done")

    task = asyncio.create_task(guard.wrap("probe", body)())
    await started.wait()

    assert guard.running == 1
    assert await guard.drain(0) == {task}  # still running after a zero grace period

    release.set()
    assert await guard.drain(5) == set()
    assert finished == ["done"]
    assert guard.running == 0


async def test_drain_without_running_jobs_returns_immediately():
    assert await JobGuard().drain(5) == set()
