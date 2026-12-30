"""Worker lifecycle: start, error isolation, end to end, graceful shutdown, signals, embedded.

No test waits for wall-clock time: jobs are fired by hand on a paused scheduler, or made due
"now" and awaited through scheduler events.
"""

import asyncio
import json
import logging
import random
import signal
import uuid
from collections.abc import Callable, Iterator
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Self

import httpx
import pytest
import respx
from apscheduler.events import EVENT_JOB_ERROR, EVENT_JOB_EXECUTED, JobExecutionEvent
from apscheduler.schedulers.base import STATE_RUNNING
from pydantic import SecretStr
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from tests.conftest import FROZEN_START, FrozenClock, sqlite_url
from tests.worker.conftest import create_monitor, fire_due, log_records, url_of

from pulseops.core.clock import SystemClock, utcnow
from pulseops.core.config import Settings
from pulseops.core.errors import ConfigurationError, DatabaseUnavailableError, NotFoundError
from pulseops.db.models import (
    AlertOutbox,
    AuditReport,
    LogWatchOffset,
    ProbeRun,
    WorkerHeartbeat,
)
from pulseops.domain.enums import (
    AlertDeliveryStatus,
    AuditStatus,
    LogFormat,
    ProbeOutcome,
    ProbeTrigger,
    WorkerState,
)
from pulseops.probes.http import ProbeHttpClients
from pulseops.services import probing, retention as retention_module
from pulseops.services.alert_deliveries import AlertDeliveryService
from pulseops.services.audits import INTERRUPTED_MESSAGE, AuditService
from pulseops.services.log_watch import WatchTarget, watch_path_key
from pulseops.services.monitors import MonitorService
from pulseops.services.retention import RetentionService
from pulseops.services.worker_heartbeat import WorkerHeartbeatService
from pulseops.worker.runner import (
    ALERT_DISPATCH_JOB_ID,
    AUDIT_RECOVERY_JOB_ID,
    AUDIT_RETENTION_JOB_ID,
    EMBEDDED_WORKER_ATTR,
    HEARTBEAT_JOB_ID,
    RECONCILE_JOB_ID,
    RETENTION_JOB_ID,
    STOP_SIGNALS,
    Worker,
    run_worker,
    start_embedded,
    stop_embedded,
    stop_on_signals,
    worker_scope,
)
from pulseops.worker.scheduler import probe_job_id, watch_job_id

RUNNER_LOGGER = "pulseops.worker.runner"

type SessionFactory = async_sessionmaker[AsyncSession]


@pytest.fixture
def opened_clients(monkeypatch: pytest.MonkeyPatch) -> list[httpx.AsyncClient]:
    """Record the HTTP clients each ``ProbeHttpClients`` opens (the real class does the work)."""
    clients: list[httpx.AsyncClient] = []

    class RecordingClients(ProbeHttpClients):
        async def __aenter__(self) -> Self:
            opened = await super().__aenter__()
            clients.extend([opened.verified, opened.unverified])
            return opened

    monkeypatch.setattr(probing, "ProbeHttpClients", RecordingClients)
    return clients


class _OnEvent(logging.Handler):
    """Call ``action`` when a record with the ``event`` name is logged."""

    def __init__(self, event: str, action: Callable[[], None]) -> None:
        super().__init__()
        self._event = event
        self._action = action

    def emit(self, record: logging.LogRecord) -> None:
        if getattr(record, "event", None) == self._event:
            self._action()


@pytest.fixture
def on_started(
    caplog: pytest.LogCaptureFixture,
) -> Iterator[Callable[[Callable[[], None]], None]]:
    """Register an action to run when the worker logs ``worker.started``."""
    caplog.set_level(logging.INFO, logger=RUNNER_LOGGER)
    logger = logging.getLogger(RUNNER_LOGGER)
    handlers: list[logging.Handler] = []

    def register(action: Callable[[], None]) -> None:
        handler = _OnEvent("worker.started", action)
        handlers.append(handler)
        logger.addHandler(handler)

    yield register
    for handler in handlers:
        logger.removeHandler(handler)


async def _runs_per_monitor(session_factory: SessionFactory) -> dict[uuid.UUID, int]:
    async with session_factory() as session:
        rows = await session.execute(
            select(ProbeRun.monitor_id, func.count().label("runs")).group_by(ProbeRun.monitor_id)
        )
        return {row.monitor_id: row.runs for row in rows}


# --- start ---------------------------------------------------------------------------------


async def test_start_reconciles_and_adds_the_reconcile_and_upkeep_jobs(
    settings: Settings,
    session_factory: SessionFactory,
    monitors: MonitorService,
    frozen_clock: FrozenClock,
    caplog: pytest.LogCaptureFixture,
):
    caplog.set_level(logging.INFO, logger=RUNNER_LOGGER)
    monitor = await create_monitor(monitors, "payments-api")

    async with worker_scope(settings, session_factory, frozen_clock, paused=True) as worker:
        jobs = {job.id: job for job in worker.scheduler.get_jobs()}

        assert set(jobs) == {
            probe_job_id(monitor.id),
            HEARTBEAT_JOB_ID,
            RECONCILE_JOB_ID,
            RETENTION_JOB_ID,
            AUDIT_RETENTION_JOB_ID,
            AUDIT_RECOVERY_JOB_ID,
        }
        reconcile, retention = jobs[RECONCILE_JOB_ID], jobs[RETENTION_JOB_ID]
        every = timedelta(seconds=settings.reconcile_interval_seconds)
        assert reconcile.trigger.interval == every
        assert reconcile.next_run_time == FROZEN_START + every
        assert retention.trigger.interval == timedelta(days=1)
        assert retention.next_run_time == FROZEN_START  # prunes at startup, then daily
        audit_retention, recovery = jobs[AUDIT_RETENTION_JOB_ID], jobs[AUDIT_RECOVERY_JOB_ID]
        assert audit_retention.trigger.interval == timedelta(days=1)
        assert audit_retention.next_run_time == FROZEN_START
        assert recovery.trigger.interval == timedelta(minutes=5)
        assert recovery.next_run_time == FROZEN_START  # sweeps at startup, then every 5 min
        for job in (audit_retention, recovery):
            assert job.coalesce is True
            assert job.max_instances == 1
        assert worker.scheduler.running

    [started] = log_records(caplog, "worker.started")
    assert started["jobs"] == 6
    assert isinstance(started["host"], str)
    assert isinstance(started["pid"], int)
    assert log_records(caplog, "worker.stopped") == [{"cancelled": 0}]


async def test_a_failed_startup_reconcile_stops_the_worker_and_closes_its_clients(
    tmp_path: Path, opened_clients: list[httpx.AsyncClient], caplog: pytest.LogCaptureFixture
):
    caplog.set_level(logging.INFO, logger=RUNNER_LOGGER)
    unmigrated = Settings(
        _env_file=None, env="test", database_url=sqlite_url(tmp_path / "unmigrated.db")
    )

    with pytest.raises(DatabaseUnavailableError):
        await run_worker(unmigrated, stop=asyncio.Event(), handle_signals=False)

    assert len(opened_clients) == 2
    assert all(client.is_closed for client in opened_clients)
    assert log_records(caplog, "worker.started") == []
    assert log_records(caplog, "worker.stopped") == [{"cancelled": 0}]


# --- running jobs --------------------------------------------------------------------------


async def test_a_failing_job_is_logged_and_the_scheduler_keeps_running_other_jobs(
    settings: Settings,
    session_factory: SessionFactory,
    monitors: MonitorService,
    router: respx.MockRouter,
    caplog: pytest.LogCaptureFixture,
):
    healthy = await create_monitor(monitors, "healthy")
    doomed = await create_monitor(monitors, "doomed")
    probe_jobs = {probe_job_id(healthy.id), probe_job_id(doomed.id)}
    events: list[JobExecutionEvent] = []
    both_ran = asyncio.Event()

    def record(event: JobExecutionEvent) -> None:
        if event.job_id in probe_jobs:
            events.append(event)
            if {e.job_id for e in events} == probe_jobs:
                both_ran.set()

    async with worker_scope(settings, session_factory, SystemClock(), paused=True) as worker:
        # Deleted after the reconcile: its job remains, so its service call raises.
        await monitors.delete(doomed.id)
        worker.scheduler.add_listener(record, EVENT_JOB_EXECUTED | EVENT_JOB_ERROR)
        due_now = utcnow()
        for job_id in probe_jobs:
            worker.scheduler.modify_job(job_id, next_run_time=due_now)

        worker.scheduler.resume()
        async with asyncio.timeout(5):  # a safety bound; the events normally arrive in ms
            await both_ran.wait()

        assert worker.scheduler.running
        assert worker.scheduler.state == STATE_RUNNING
        assert all(event.code == EVENT_JOB_EXECUTED for event in events)

    assert log_records(caplog, "worker.job_error") == [
        {"job": "probe", "monitor_id": str(doomed.id)}
    ]
    assert await _runs_per_monitor(session_factory) == {healthy.id: 1}


async def test_two_reconcile_cycles_and_fired_jobs_produce_probe_runs(
    settings: Settings,
    session_factory: SessionFactory,
    monitors: MonitorService,
    frozen_clock: FrozenClock,
    rng: random.Random,
    router: respx.MockRouter,
):
    alpha = await create_monitor(monitors, "alpha")
    bravo = await create_monitor(monitors, "bravo")

    # Cycle 1: the startup reconcile schedules alpha and bravo.
    async with worker_scope(
        settings, session_factory, frozen_clock, paused=True, rng=rng
    ) as worker:
        first = await fire_due(worker.scheduler, frozen_clock.advance(30))
        assert set(first) == {
            probe_job_id(alpha.id),
            probe_job_id(bravo.id),
            HEARTBEAT_JOB_ID,
            RECONCILE_JOB_ID,
            RETENTION_JOB_ID,
            AUDIT_RETENTION_JOB_ID,
            AUDIT_RECOVERY_JOB_ID,
        }

        await monitors.pause(bravo.id)
        charlie = await create_monitor(monitors, "charlie")
        # Cycle 2: the reconcile job drops bravo and schedules charlie.
        await worker.scheduler.get_job(RECONCILE_JOB_ID).func()
        assert {job.id for job in worker.scheduler.get_jobs()} == {
            probe_job_id(alpha.id),
            probe_job_id(charlie.id),
            HEARTBEAT_JOB_ID,
            RECONCILE_JOB_ID,
            RETENTION_JOB_ID,
            AUDIT_RETENTION_JOB_ID,
            AUDIT_RECOVERY_JOB_ID,
        }

        second = await fire_due(worker.scheduler, frozen_clock.advance(65))
        assert set(second) == {
            probe_job_id(alpha.id),
            probe_job_id(charlie.id),
            HEARTBEAT_JOB_ID,
            RECONCILE_JOB_ID,
        }

    assert await _runs_per_monitor(session_factory) == {alpha.id: 2, bravo.id: 1, charlie.id: 1}
    assert router.calls.call_count == 4
    async with session_factory() as session:
        runs = (await session.execute(select(ProbeRun))).scalars().all()
    assert {(run.trigger, run.outcome) for run in runs} == {
        (ProbeTrigger.SCHEDULED, ProbeOutcome.SUCCESS)
    }


# --- heartbeat (§8.7) ------------------------------------------------------------------------


async def test_the_heartbeat_job_beats_at_startup_then_every_15_s_and_never_piles_up(
    settings: Settings, session_factory: SessionFactory, frozen_clock: FrozenClock
):
    heartbeat = WorkerHeartbeatService(session_factory, frozen_clock)

    async with worker_scope(settings, session_factory, frozen_clock, paused=True) as worker:
        job = worker.scheduler.get_job(HEARTBEAT_JOB_ID)
        assert job.next_run_time == FROZEN_START
        assert job.trigger.interval == timedelta(seconds=15)
        assert job.coalesce is True
        assert job.max_instances == 1

        assert (await heartbeat.liveness()).state is WorkerState.NEVER
        assert HEARTBEAT_JOB_ID in await fire_due(worker.scheduler, frozen_clock.now())
        assert (await heartbeat.liveness()).last_seen_at == FROZEN_START
        later = frozen_clock.advance(15)
        assert HEARTBEAT_JOB_ID in await fire_due(worker.scheduler, later)
        assert (await heartbeat.liveness()).last_seen_at == later

    # Stopping writes nothing: the row simply ages, however the worker ended.
    assert (await heartbeat.liveness()).last_seen_at == later


async def test_the_heartbeat_runs_while_every_probe_slot_is_stuck(
    settings: Settings,
    session_factory: SessionFactory,
    monitors: MonitorService,
    router: respx.MockRouter,
):
    names = ("alpha", "bravo", "charlie")
    created = [await create_monitor(monitors, name) for name in names]
    one_slot = settings.model_copy(update={"max_concurrent_probes": 1})
    stuck, release = asyncio.Event(), asyncio.Event()

    async def hang(request: httpx.Request) -> httpx.Response:
        stuck.set()
        await release.wait()
        return httpx.Response(200)

    [every_monitor] = router.routes
    every_monitor.mock(side_effect=hang)
    beats: list[JobExecutionEvent] = []
    beaten = asyncio.Event()

    def record(event: JobExecutionEvent) -> None:
        if event.job_id == HEARTBEAT_JOB_ID:
            beats.append(event)
            beaten.set()

    async with worker_scope(one_slot, session_factory, SystemClock(), paused=True) as worker:
        # Only the probes are due: one takes the slot, the others queue behind it.
        worker.scheduler.modify_job(HEARTBEAT_JOB_ID, next_run_time=utcnow() + timedelta(hours=1))
        for monitor in created:
            worker.scheduler.modify_job(probe_job_id(monitor.id), next_run_time=utcnow())
        worker.scheduler.add_listener(record, EVENT_JOB_EXECUTED | EVENT_JOB_ERROR)
        worker.scheduler.resume()
        async with asyncio.timeout(5):  # a safety bound; the events normally arrive in ms
            await stuck.wait()
            assert beats == []
            worker.scheduler.modify_job(HEARTBEAT_JOB_ID, next_run_time=utcnow())
            await beaten.wait()

        assert [event.code for event in beats] == [EVENT_JOB_EXECUTED]
        liveness = await WorkerHeartbeatService(session_factory, SystemClock()).liveness()
        assert liveness.state is WorkerState.OK
        assert await _runs_per_monitor(session_factory) == {}  # no probe has finished yet
        release.set()


async def test_a_failed_heartbeat_is_logged_and_the_probes_go_on(
    settings: Settings,
    session_factory: SessionFactory,
    monitors: MonitorService,
    frozen_clock: FrozenClock,
    router: respx.MockRouter,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
):
    monitor = await create_monitor(monitors, "alpha")

    async def locked(self: WorkerHeartbeatService) -> None:
        raise DatabaseUnavailableError("database is locked")

    monkeypatch.setattr(WorkerHeartbeatService, "beat", locked)
    async with worker_scope(settings, session_factory, frozen_clock, paused=True) as worker:
        fired = await fire_due(worker.scheduler, frozen_clock.advance(30))

    assert {HEARTBEAT_JOB_ID, probe_job_id(monitor.id)} <= set(fired)
    assert [record["job"] for record in log_records(caplog, "worker.job_error")] == ["heartbeat"]
    assert await _runs_per_monitor(session_factory) == {monitor.id: 1}


# --- upkeep: audit retention and recovery (§12.1, §13) ----------------------------------------


async def _add_report(
    session_factory: SessionFactory, age: timedelta, status: AuditStatus = AuditStatus.COMPLETED
) -> uuid.UUID:
    report = AuditReport(
        source_name="access.log",
        source_sha256="",
        source_bytes=0,
        log_format=LogFormat.JSONL,
        status=status,
        created_at=FROZEN_START - age,
    )
    async with session_factory() as session, session.begin():
        session.add(report)
    return report.id


async def test_worker_startup_prunes_old_audits_and_ends_interrupted_ones(
    settings: Settings, session_factory: SessionFactory, frozen_clock: FrozenClock
):
    await _add_report(session_factory, timedelta(days=31))
    crashed = await _add_report(session_factory, timedelta(hours=2), AuditStatus.RUNNING)
    live = await _add_report(session_factory, timedelta(minutes=1), AuditStatus.RUNNING)

    async with worker_scope(settings, session_factory, frozen_clock, paused=True) as worker:
        fired = await fire_due(worker.scheduler, frozen_clock.now())

    assert {AUDIT_RETENTION_JOB_ID, AUDIT_RECOVERY_JOB_ID} <= set(fired)
    reports = {report.id: report for report in await _audit_reports(session_factory)}
    assert set(reports) == {crashed, live}
    assert reports[crashed].status is AuditStatus.FAILED
    assert reports[crashed].error_message == INTERRUPTED_MESSAGE
    # Another process may still be running it: only its age counts, at startup too.
    assert reports[live].status is AuditStatus.RUNNING


@pytest.mark.parametrize(
    ("service", "method", "failed", "others"),
    [
        (RetentionService, "prune", "retention", {"audit_retention", "audit_recovery"}),
        (RetentionService, "prune_audit_reports", "audit_retention", {"retention"}),
        (AuditService, "fail_interrupted", "audit_recovery", {"retention", "audit_retention"}),
    ],
)
async def test_one_failing_upkeep_job_never_stops_the_others(
    settings: Settings,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
    service: type,
    method: str,
    failed: str,
    others: set[str],
):
    async def locked(self: object) -> int:
        raise DatabaseUnavailableError("database is locked")

    monkeypatch.setattr(service, method, locked)
    async with worker_scope(settings, session_factory, frozen_clock, paused=True) as worker:
        fired = await fire_due(worker.scheduler, frozen_clock.now())

    assert others | {failed, HEARTBEAT_JOB_ID} <= set(fired)
    assert [record["job"] for record in log_records(caplog, "worker.job_error")] == [failed]


# --- shutdown ------------------------------------------------------------------------------


async def test_stop_ends_a_running_prune_after_its_current_batch(
    settings: Settings,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
):
    caplog.set_level(logging.INFO, logger=RUNNER_LOGGER)
    monkeypatch.setattr(retention_module, "PRUNE_BATCH_ROWS", 2)
    for days in range(6):
        await _add_report(session_factory, timedelta(days=40 + days))
    between_batches, release = asyncio.Event(), asyncio.Event()

    async def pause(seconds: float) -> None:
        between_batches.set()
        await release.wait()

    async with worker_scope(settings, session_factory, frozen_clock, paused=True) as worker:
        monkeypatch.setattr(worker.retention, "_sleep", pause)
        prune = worker.scheduler.get_job(AUDIT_RETENTION_JOB_ID).func
        job = asyncio.create_task(prune())
        await between_batches.wait()
        stopping = asyncio.create_task(worker.stop())
        await asyncio.sleep(0)  # a yield, not a delay: stop() is now draining
        release.set()
        await stopping

        assert job.done()
        assert not job.cancelled()

    # The committed batch stays deleted, the rest waits for the next run, nothing was cut off.
    assert len(await _audit_reports(session_factory)) == 4
    assert log_records(caplog, "worker.stopped") == [{"cancelled": 0}]
    assert log_records(caplog, "worker.job_error") == []


async def test_run_worker_returns_cleanly_when_its_stop_event_is_set_and_closes_both_clients(
    settings: Settings,
    engine: AsyncEngine,
    opened_clients: list[httpx.AsyncClient],
    on_started: Callable[[Callable[[], None]], None],
    caplog: pytest.LogCaptureFixture,
):
    stop = asyncio.Event()
    on_started(stop.set)

    await run_worker(settings, stop=stop, handle_signals=False)

    assert len(opened_clients) == 2
    assert all(client.is_closed for client in opened_clients)
    assert [r.event for r in caplog.records if getattr(r, "event", "").startswith("worker.")][
        -1
    ] == "worker.stopped"
    assert log_records(caplog, "worker.stopped") == [{"cancelled": 0}]


async def test_stop_waits_for_a_running_job_to_finish(
    settings: Settings, session_factory: SessionFactory, frozen_clock: FrozenClock
):
    started, release = asyncio.Event(), asyncio.Event()
    finished: list[str] = []

    async def slow_probe() -> None:
        started.set()
        await release.wait()
        finished.append("probe")

    async with worker_scope(settings, session_factory, frozen_clock, paused=True) as worker:
        job = asyncio.create_task(worker.guard.wrap("probe", slow_probe)())
        await started.wait()
        stopping = asyncio.create_task(worker.stop())
        await asyncio.sleep(0)  # a yield, not a delay: stop() is now draining

        assert not stopping.done()
        release.set()
        await stopping

        assert finished == ["probe"]
        assert job.done()
        assert not job.cancelled()
        assert not worker.scheduler.running


async def test_stop_cancels_jobs_still_running_after_the_grace_period(
    settings: Settings,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    caplog: pytest.LogCaptureFixture,
):
    caplog.set_level(logging.INFO, logger=RUNNER_LOGGER)
    started = asyncio.Event()

    async def stuck_probe() -> None:
        started.set()
        await asyncio.Event().wait()  # never set

    async with worker_scope(settings, session_factory, frozen_clock, paused=True) as worker:
        job = asyncio.create_task(worker.guard.wrap("probe", stuck_probe)())
        await started.wait()

        await worker.stop(grace_seconds=0)

        assert job.cancelled()
        assert worker.guard.running == 0
    assert log_records(caplog, "worker.stopped") == [{"cancelled": 1}]
    assert log_records(caplog, "worker.job_error") == []


# --- signals -------------------------------------------------------------------------------


@pytest.mark.parametrize("signum", STOP_SIGNALS)
async def test_stop_on_signals_sets_the_stop_event_and_restores_the_handler(
    signum: signal.Signals,
):
    before = signal.getsignal(signum)
    stop = asyncio.Event()

    with stop_on_signals(stop):
        assert signal.getsignal(signum) != before
        signal.raise_signal(signum)
        async with asyncio.timeout(5):  # a safety bound; the handler runs immediately
            await stop.wait()

    assert signal.getsignal(signum) == before


@pytest.mark.parametrize("signum", STOP_SIGNALS)
async def test_run_worker_stops_gracefully_on_a_stop_signal(
    settings: Settings,
    engine: AsyncEngine,
    opened_clients: list[httpx.AsyncClient],
    on_started: Callable[[Callable[[], None]], None],
    caplog: pytest.LogCaptureFixture,
    signum: signal.Signals,
):
    before = {sig: signal.getsignal(sig) for sig in STOP_SIGNALS}
    on_started(lambda: signal.raise_signal(signum))

    await run_worker(settings)

    assert {sig: signal.getsignal(sig) for sig in STOP_SIGNALS} == before
    assert all(client.is_closed for client in opened_clients)
    assert log_records(caplog, "worker.stopped") == [{"cancelled": 0}]


# --- embedded ------------------------------------------------------------------------------


async def test_the_embedded_worker_starts_and_stops_on_the_app_state(
    settings: Settings, session_factory: SessionFactory, router: respx.MockRouter
):
    app_state = SimpleNamespace(settings=settings, session_factory=session_factory)

    worker = await start_embedded(app_state)
    try:
        assert worker.scheduler.running
        assert getattr(app_state, EMBEDDED_WORKER_ATTR).worker is worker
        with pytest.raises(RuntimeError, match="already running"):
            await start_embedded(app_state)
    finally:
        await stop_embedded(app_state)

    assert not worker.scheduler.running
    assert getattr(app_state, EMBEDDED_WORKER_ATTR) is None
    await stop_embedded(app_state)  # stopping twice is a no-op


# --- log watching (§12.5) --------------------------------------------------------------------


def _log(path: Path, data: bytes = b"") -> Path:
    path.write_bytes(data)
    return path


def _append(path: Path, data: bytes) -> None:
    with path.open("ab") as handle:
        handle.write(data)


async def _audit_reports(session_factory: SessionFactory) -> list[AuditReport]:
    async with session_factory() as session:
        return list(await session.scalars(select(AuditReport).order_by(AuditReport.source_name)))


JSONL_LINE = b'{"ts": "2026-12-01T10:00:00Z", "status": 200}\n'
NGINX_LINE = b'203.0.113.7 - - [01/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 500 5 "-" "curl/8"\n'


async def test_watch_paths_add_one_guarded_watch_job_per_file_alongside_probe_jobs(
    router: respx.MockRouter,
    settings: Settings,
    session_factory: SessionFactory,
    monitors: MonitorService,
    frozen_clock: FrozenClock,
    tmp_path: Path,
):
    monitor = await create_monitor(monitors, "edge")
    app_log = _log(tmp_path / "app.jsonl", JSONL_LINE)
    access_log = _log(tmp_path / "access.log")
    watching = settings.model_copy(
        update={
            "watch_paths": f"{app_log}:jsonl, {access_log}:nginx_combined:edge",
            "watch_interval_seconds": 9,
        }
    )

    async with worker_scope(watching, session_factory, frozen_clock, paused=True) as worker:
        jobs = {job.id: job for job in worker.scheduler.get_jobs()}

        assert set(jobs) == {
            probe_job_id(monitor.id),
            HEARTBEAT_JOB_ID,
            RECONCILE_JOB_ID,
            RETENTION_JOB_ID,
            AUDIT_RETENTION_JOB_ID,
            AUDIT_RECOVERY_JOB_ID,
            watch_job_id(0),
            watch_job_id(1),
        }
        for job_id in (watch_job_id(0), watch_job_id(1)):
            assert jobs[job_id].trigger.interval == timedelta(seconds=9)
            assert jobs[job_id].next_run_time == FROZEN_START + timedelta(seconds=9)
            assert jobs[job_id].misfire_grace_time == 4
            assert jobs[job_id].max_instances == 1
        assert [watcher.target for watcher in worker.watchers] == [
            WatchTarget(app_log, LogFormat.JSONL, None),
            WatchTarget(access_log, LogFormat.NGINX_COMBINED, monitor.id, "edge", monitor.url),
        ]
        # The worker starts at the end of each file: existing lines are not audited.
        assert worker.watchers[0].tailer.offset == len(JSONL_LINE)


async def test_firing_watch_jobs_audits_new_lines_into_reports(
    router: respx.MockRouter,
    settings: Settings,
    session_factory: SessionFactory,
    monitors: MonitorService,
    frozen_clock: FrozenClock,
    tmp_path: Path,
):
    monitor = await create_monitor(monitors, "edge")
    app_log = _log(tmp_path / "app.jsonl", JSONL_LINE)
    access_log = _log(tmp_path / "access.log")
    watching = settings.model_copy(
        update={"watch_paths": f"{app_log}:jsonl,{access_log}:nginx_combined:edge"}
    )

    async with worker_scope(watching, session_factory, frozen_clock, paused=True) as worker:
        _append(app_log, JSONL_LINE * 2)
        _append(access_log, NGINX_LINE * 3)
        frozen_clock.advance(watching.watch_interval_seconds)
        fired = await fire_due(worker.scheduler, frozen_clock.now())
        again = await fire_due(worker.scheduler, frozen_clock.now())

    assert {watch_job_id(0), watch_job_id(1)} <= set(fired)
    assert again == []
    access, app = await _audit_reports(session_factory)
    assert (app.source_name, app.status, app.lines_total, app.monitor_id) == (
        "app.jsonl",
        AuditStatus.COMPLETED,
        2,
        None,
    )
    assert (access.source_name, access.log_format, access.lines_total, access.monitor_id) == (
        "access.log",
        LogFormat.NGINX_COMBINED,
        3,
        monitor.id,
    )


async def test_a_rejected_watch_batch_does_not_fail_the_job(
    settings: Settings,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
):
    caplog.set_level(logging.INFO)
    app_log = _log(tmp_path / "app.jsonl")
    watching = settings.model_copy(update={"watch_paths": f"{app_log}:jsonl"})

    async with worker_scope(watching, session_factory, frozen_clock, paused=True) as worker:
        job = worker.scheduler.get_job(watch_job_id(0))
        _append(app_log, b"not json\n" * 3)
        await job.func()
        _append(app_log, JSONL_LINE)
        await job.func()

    assert log_records(caplog, "worker.job_error") == []
    assert len(log_records(caplog, "watch.rejected")) == 1
    statuses = sorted(report.status for report in await _audit_reports(session_factory))
    assert statuses == [AuditStatus.COMPLETED, AuditStatus.FAILED]


async def test_reconcile_leaves_watch_jobs_alone(
    settings: Settings,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    tmp_path: Path,
):
    app_log = _log(tmp_path / "app.jsonl")
    watching = settings.model_copy(update={"watch_paths": f"{app_log}:jsonl"})

    async with worker_scope(watching, session_factory, frozen_clock, paused=True) as worker:
        await worker.reconciler.sync()

        assert worker.scheduler.get_job(watch_job_id(0)) is not None


async def test_an_unknown_watch_monitor_stops_the_worker_from_starting(
    settings: Settings,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    tmp_path: Path,
):
    watching = settings.model_copy(
        update={"watch_paths": f"{_log(tmp_path / 'app.jsonl')}:jsonl:ghost"}
    )

    with pytest.raises(NotFoundError) as caught:
        async with worker_scope(watching, session_factory, frozen_clock, paused=True):
            pytest.fail("the worker must not start")

    assert caught.value.code == "monitor_not_found"


async def test_malformed_watch_paths_stop_the_worker_before_it_starts(
    settings: Settings, session_factory: SessionFactory, frozen_clock: FrozenClock
):
    watching = settings.model_copy(update={"watch_paths": "/var/log/app.log:csv"})

    with pytest.raises(ConfigurationError, match="PULSEOPS_WATCH_PATHS entry 1"):
        async with worker_scope(watching, session_factory, frozen_clock, paused=True):
            pytest.fail("the worker must not start")


# --- #54: crash-safe watch offsets across restarts (§12.5, ADR-15) ---------------------------


async def _run_watch_job(
    settings: Settings, session_factory: SessionFactory, clock: FrozenClock, polls: int = 1
) -> None:
    """One worker lifetime: start, fire the first watch job ``polls`` times, stop."""
    async with worker_scope(settings, session_factory, clock, paused=True) as worker:
        for _ in range(polls):
            await worker.scheduler.get_job(watch_job_id(0)).func()


async def _saved_offsets(session_factory: SessionFactory) -> list[LogWatchOffset]:
    async with session_factory() as session:
        return list(await session.scalars(select(LogWatchOffset)))


def _rotate(path: Path, data: bytes) -> None:
    path.rename(path.with_suffix(".1"))
    path.write_bytes(data)


def _truncate(path: Path, data: bytes) -> None:
    with path.open("r+b") as handle:  # copytruncate keeps the inode
        handle.truncate(0)
        handle.write(data)


async def test_a_restarted_worker_audits_lines_written_while_it_was_down(
    settings: Settings,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
):
    caplog.set_level(logging.INFO)
    app_log = _log(tmp_path / "app.jsonl", JSONL_LINE * 5)  # history from before any watch
    watching = settings.model_copy(update={"watch_paths": f"{app_log}:jsonl"})
    await _run_watch_job(watching, session_factory, frozen_clock)
    # First watch: started at the end, and that start position is already saved.
    [row] = await _saved_offsets(session_factory)
    assert row.byte_offset == len(JSONL_LINE) * 5
    assert row.path_key == watch_path_key(app_log)
    assert await _audit_reports(session_factory) == []

    _append(app_log, JSONL_LINE * 3)  # the worker is down
    await _run_watch_job(watching, session_factory, frozen_clock)

    [report] = await _audit_reports(session_factory)
    assert report.lines_total == 3
    starts = [record["start"] for record in log_records(caplog, "watch.started")]
    assert starts == ["end", "saved"]
    [row] = await _saved_offsets(session_factory)
    assert row.byte_offset == len(JSONL_LINE) * 8


@pytest.mark.parametrize(
    ("change", "expected_start"),
    [(_rotate, "rotated"), (_truncate, "truncated")],
    ids=["rotated", "truncated"],
)
async def test_a_restarted_worker_reads_a_rotated_or_truncated_file_from_byte_zero(
    settings: Settings,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    change: Callable[[Path, bytes], None],
    expected_start: str,
):
    caplog.set_level(logging.INFO)
    app_log = _log(tmp_path / "app.jsonl", JSONL_LINE * 4)
    watching = settings.model_copy(update={"watch_paths": f"{app_log}:jsonl"})
    await _run_watch_job(watching, session_factory, frozen_clock)

    change(app_log, JSONL_LINE * 2)  # shorter than the saved offset either way
    await _run_watch_job(watching, session_factory, frozen_clock)

    [report] = await _audit_reports(session_factory)
    assert report.lines_total == 2
    assert [record["start"] for record in log_records(caplog, "watch.started")][-1] == (
        expected_start
    )
    assert len(log_records(caplog, f"watch.{expected_start}")) == 1


async def test_a_crash_mid_batch_re_audits_the_batch_after_a_restart(
    settings: Settings,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
):
    caplog.set_level(logging.INFO)
    app_log = _log(tmp_path / "app.jsonl")
    watching = settings.model_copy(update={"watch_paths": f"{app_log}:jsonl"})
    real_run_audit = AuditService.run_audit
    crashes = [RuntimeError("the process died mid-batch")]

    async def crash_once(self: AuditService, *args: object, **kwargs: object) -> object:
        if crashes:
            raise crashes.pop()
        return await real_run_audit(self, *args, **kwargs)  # type: ignore[arg-type]  # pass-through

    monkeypatch.setattr(AuditService, "run_audit", crash_once)
    async with worker_scope(watching, session_factory, frozen_clock, paused=True) as worker:
        _append(app_log, JSONL_LINE * 2)
        await worker.scheduler.get_job(watch_job_id(0)).func()  # the guard logs the crash
    assert len(log_records(caplog, "worker.job_error")) == 1
    [row] = await _saved_offsets(session_factory)
    assert row.byte_offset == 0  # still the start: the crashed batch was never handled

    await _run_watch_job(watching, session_factory, frozen_clock)

    [report] = await _audit_reports(session_factory)
    assert report.lines_total == 2


async def test_a_partial_line_at_shutdown_is_audited_whole_after_a_restart(
    settings: Settings,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    tmp_path: Path,
):
    app_log = _log(tmp_path / "app.jsonl")
    watching = settings.model_copy(update={"watch_paths": f"{app_log}:jsonl"})
    head, rest = JSONL_LINE[:20], JSONL_LINE[20:]
    async with worker_scope(watching, session_factory, frozen_clock, paused=True) as worker:
        _append(app_log, JSONL_LINE + head)
        await worker.scheduler.get_job(watch_job_id(0)).func()
    [row] = await _saved_offsets(session_factory)
    assert row.byte_offset == len(JSONL_LINE)  # not past the unfinished line

    _append(app_log, rest)
    await _run_watch_job(watching, session_factory, frozen_clock)

    reports = await _audit_reports(session_factory)
    assert [(report.lines_total, report.lines_rejected) for report in reports] == [(1, 0), (1, 0)]


async def test_a_watch_offset_keeps_the_monitor_until_it_is_deleted(
    settings: Settings,
    session_factory: SessionFactory,
    monitors: MonitorService,
    frozen_clock: FrozenClock,
    tmp_path: Path,
):
    monitor = await create_monitor(monitors, "edge")
    app_log = _log(tmp_path / "access.log")
    watching = settings.model_copy(update={"watch_paths": f"{app_log}:nginx_combined:edge"})
    await _run_watch_job(watching, session_factory, frozen_clock)
    assert [row.monitor_id for row in await _saved_offsets(session_factory)] == [monitor.id]

    await monitors.delete(monitor.id)

    assert [row.monitor_id for row in await _saved_offsets(session_factory)] == [None]


async def test_a_watch_path_too_long_to_save_stops_the_worker_before_it_starts(
    settings: Settings, session_factory: SessionFactory, frozen_clock: FrozenClock
):
    long_path = "/" + "d" * 1100 + "/app.log"
    watching = settings.model_copy(update={"watch_paths": f"{long_path}:jsonl"})

    with pytest.raises(ConfigurationError, match="longer than 1024 characters"):
        async with worker_scope(watching, session_factory, frozen_clock, paused=True) as worker:
            pytest.fail(f"the worker must not start: {worker}")


# --- alerts (§8.6) ---------------------------------------------------------------------------

WEBHOOK_URL = "https://hooks.example.test/worker/secret-token"


def _alerting(settings: Settings, **values: object) -> Settings:
    return settings.model_copy(update={"alert_webhook_url": SecretStr(WEBHOOK_URL), **values})


def _error_burst(count: int = 20) -> bytes:
    """``count`` 5xx JSONL lines in one minute: AUD002 fires (critical)."""
    return b"".join(
        json.dumps({"ts": f"2026-12-01T10:00:{i:02d}Z", "status": 500}).encode() + b"\n"
        for i in range(count)
    )


async def _dispatch(worker: Worker) -> None:
    await worker.scheduler.get_job(ALERT_DISPATCH_JOB_ID).func()


@pytest.mark.parametrize("configured", [True, False])
async def test_the_dispatch_job_and_the_heartbeat_flag_follow_the_webhook_setting(
    settings: Settings, session_factory: SessionFactory, frozen_clock: FrozenClock, configured: bool
):
    chosen = _alerting(settings) if configured else settings

    async with worker_scope(chosen, session_factory, frozen_clock, paused=True) as worker:
        job = worker.scheduler.get_job(ALERT_DISPATCH_JOB_ID)
        await worker.scheduler.get_job(HEARTBEAT_JOB_ID).func()

    async with session_factory() as session:
        [heartbeat] = (await session.execute(select(WorkerHeartbeat))).scalars()
    assert heartbeat.alert_webhook_configured is configured
    assert (job is not None) is configured
    if job is not None:
        assert job.trigger.interval == timedelta(seconds=5)
        assert job.next_run_time == FROZEN_START  # continues at once after a restart
        assert job.max_instances == 1


async def test_a_probe_job_that_opens_an_incident_alerts_the_webhook(
    router: respx.MockRouter,
    settings: Settings,
    session_factory: SessionFactory,
    monitors: MonitorService,
    frozen_clock: FrozenClock,
):
    webhook = router.post(WEBHOOK_URL).mock(return_value=httpx.Response(204))
    # Every monitored URL answers 200, so expecting 204 fails at once.
    monitor = await create_monitor(
        monitors, "checkout", expected_status_codes=[204], failure_threshold=1
    )

    async with worker_scope(
        _alerting(settings), session_factory, frozen_clock, paused=True
    ) as worker:
        await worker.scheduler.get_job(probe_job_id(monitor.id)).func()
        await worker.scheduler.get_job(probe_job_id(monitor.id)).func()  # EXTEND: no alert
        assert webhook.call_count == 0  # queued: the probe does not wait for the webhook
        await _dispatch(worker)

    assert webhook.call_count == 1
    payload = json.loads(webhook.calls.last.request.content)
    assert payload["event"] == "incident.opened"
    assert payload["monitor"] == {
        "id": str(monitor.id),
        "name": "checkout",
        "url": url_of("checkout"),
    }
    assert payload["text"].startswith("[PulseOps] CRITICAL: checkout is down: status_mismatch")


async def test_a_watch_job_with_a_critical_batch_alerts_the_webhook(
    router: respx.MockRouter,
    settings: Settings,
    session_factory: SessionFactory,
    monitors: MonitorService,
    frozen_clock: FrozenClock,
    tmp_path: Path,
):
    webhook = router.post(WEBHOOK_URL).mock(return_value=httpx.Response(200))
    monitor = await create_monitor(monitors, "edge")
    app_log = _log(tmp_path / "app.jsonl")
    watching = _alerting(settings, watch_paths=f"{app_log}:jsonl:edge")

    async with worker_scope(watching, session_factory, frozen_clock, paused=True) as worker:
        _append(app_log, _error_burst())
        await worker.scheduler.get_job(watch_job_id(0)).func()
        _append(app_log, JSONL_LINE)
        await worker.scheduler.get_job(watch_job_id(0)).func()  # a clean batch: no alert
        await _dispatch(worker)

    assert webhook.call_count == 1
    payload = json.loads(webhook.calls.last.request.content)
    assert payload["event"] == "audit.findings"
    assert payload["severity"] == "critical"
    assert payload["monitor"]["name"] == "edge"
    assert payload["monitor"]["id"] == str(monitor.id)
    assert payload["audit_report"]["source_name"] == "app.jsonl"
    assert [f["rule_id"] for f in payload["audit_report"]["findings"]] == ["AUD002"]


async def test_an_unsent_alert_survives_a_worker_restart(
    router: respx.MockRouter,
    settings: Settings,
    session_factory: SessionFactory,
    monitors: MonitorService,
    frozen_clock: FrozenClock,
    caplog: pytest.LogCaptureFixture,
):
    caplog.set_level(logging.INFO)
    webhook = router.post(WEBHOOK_URL).mock(side_effect=httpx.ConnectError("refused"))
    monitor = await create_monitor(
        monitors, "checkout", expected_status_codes=[204], failure_threshold=1
    )
    alerting = _alerting(settings)
    history = AlertDeliveryService(session_factory, frozen_clock, settings)

    async with worker_scope(alerting, session_factory, frozen_clock, paused=True) as worker:
        await worker.scheduler.get_job(probe_job_id(monitor.id)).func()
        await _dispatch(worker)

    # The failure touched neither the probe nor its incident, and the alert waits for a retry.
    assert log_records(caplog, "worker.job_error") == []
    assert (await monitors.get(monitor.id)).status.value == "down"
    assert (await history.list()).items == []
    assert (await history.status()).pending == 1
    first_id = json.loads(webhook.calls.last.request.content)["id"]

    webhook.mock(side_effect=None, return_value=httpx.Response(204))
    frozen_clock.advance(5)
    async with worker_scope(alerting, session_factory, frozen_clock, paused=True) as worker:
        await _dispatch(worker)

    assert json.loads(webhook.calls.last.request.content)["id"] == first_id
    [delivery] = (await history.list()).items
    assert (delivery.status, delivery.attempts) == (AlertDeliveryStatus.DELIVERED, 2)
    assert delivery.monitor_name == "checkout"


async def test_stopping_the_worker_leaves_the_rest_of_a_burst_queued(
    router: respx.MockRouter,
    settings: Settings,
    session_factory: SessionFactory,
    monitors: MonitorService,
    frozen_clock: FrozenClock,
):
    for name in ("alpha", "bravo", "charlie"):
        await create_monitor(monitors, name, expected_status_codes=[204], failure_threshold=1)
    asked, answer = asyncio.Event(), asyncio.Event()

    async def slow(request: httpx.Request) -> httpx.Response:
        asked.set()
        await answer.wait()
        return httpx.Response(204)

    webhook = router.post(WEBHOOK_URL).mock(side_effect=slow)

    async with worker_scope(
        _alerting(settings), session_factory, frozen_clock, paused=True
    ) as worker:
        for monitor in (await monitors.list(limit=10)).items:
            await worker.scheduler.get_job(probe_job_id(monitor.id)).func()
        dispatch = asyncio.create_task(_dispatch(worker))
        await asked.wait()
        stopping = asyncio.create_task(worker.stop())
        await asyncio.sleep(0)  # a yield, not a delay: lets the stop request run
        answer.set()
        await asyncio.gather(stopping, dispatch)

    status = await AlertDeliveryService(session_factory, frozen_clock, settings).status()
    assert webhook.call_count == 1  # the current alert was finished, the others were not started
    assert status.pending == 2


async def test_without_a_webhook_url_the_worker_sends_no_alert(
    router: respx.MockRouter,
    settings: Settings,
    session_factory: SessionFactory,
    monitors: MonitorService,
    frozen_clock: FrozenClock,
    tmp_path: Path,
):
    monitor = await create_monitor(
        monitors, "checkout", expected_status_codes=[204], failure_threshold=1
    )
    app_log = _log(tmp_path / "app.jsonl")
    watching = settings.model_copy(update={"watch_paths": f"{app_log}:jsonl"})

    async with worker_scope(watching, session_factory, frozen_clock, paused=True) as worker:
        await worker.scheduler.get_job(probe_job_id(monitor.id)).func()
        _append(app_log, _error_burst())
        await worker.scheduler.get_job(watch_job_id(0)).func()

    assert (await monitors.get(monitor.id)).status.value == "down"
    assert {call.request.method for call in router.calls} == {"GET"}
    # Nothing is queued either: without a webhook the outbox can never grow (ADR-18).
    async with session_factory() as session:
        assert await session.scalar(select(func.count()).select_from(AlertOutbox)) == 0


async def test_the_embedded_worker_alerts_the_webhook(
    router: respx.MockRouter,
    settings: Settings,
    session_factory: SessionFactory,
    monitors: MonitorService,
):
    webhook = router.post(WEBHOOK_URL).mock(return_value=httpx.Response(204))
    # A daily interval: the running scheduler will not fire the job during the test.
    monitor = await create_monitor(
        monitors,
        "checkout",
        expected_status_codes=[204],
        failure_threshold=1,
        interval_seconds=86400,
    )
    app_state = SimpleNamespace(settings=_alerting(settings), session_factory=session_factory)

    # The real clock, as in production: every job's first run lies in the future.
    worker = await start_embedded(app_state)
    try:
        await worker.scheduler.get_job(probe_job_id(monitor.id)).func()
        await _dispatch(worker)
    finally:
        await stop_embedded(app_state)

    assert webhook.call_count == 1
    assert json.loads(webhook.calls.last.request.content)["event"] == "incident.opened"
