"""Worker lifecycle: start, run until stopped, shut down gracefully (ARCHITECTURE §3, §11, ADR-2).

``run_worker`` is the ``pulseops worker`` process: it owns the engine, the two probe HTTP clients
and the scheduler, and stops on SIGINT/SIGTERM. Besides probing, the scheduler polls each log
file listed in ``PULSEOPS_WATCH_PATHS`` (§12.5), records a heartbeat every 15 s, which tells the
API that the worker is alive (§8.7), sends queued webhook alerts every 5 s when
``PULSEOPS_ALERT_WEBHOOK_URL`` is set (§8.6), prunes old history daily (§13) and ends interrupted
audits every 5 min (§12.1). ``start_embedded``/``stop_embedded`` run the
same worker inside the API process on the API's session factory (``serve --embedded-worker``).

Shutdown stops scheduling new runs, ends a running prune after its current batch and a running
alert dispatch after its current alert, waits at most ``SHUTDOWN_GRACE_SECONDS`` for running jobs,
cancels the rest, and only then closes the HTTP clients and the engine. Alerts not sent yet stay in
the outbox and go out after the next start (ADR-18).
"""

import asyncio
import logging
import os
import random
import signal
import socket
from collections.abc import AsyncIterator, Iterator, Sequence
from contextlib import AsyncExitStack, asynccontextmanager, contextmanager, nullcontext
from dataclasses import dataclass
from datetime import timedelta
from functools import partial
from types import FrameType
from typing import Final, Protocol

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pulseops.core.clock import Clock, SystemClock
from pulseops.core.config import Settings
from pulseops.core.logging import log_event
from pulseops.db.engine import create_engine, create_session_factory
from pulseops.services.alert_outbox import (
    DISPATCH_INTERVAL,
    AlertOutboxService,
    open_alert_outbox,
)
from pulseops.services.audits import AuditService
from pulseops.services.log_watch import (
    LogWatcher,
    parse_watch_paths,
    resolve_watch_targets,
    watch_path_key,
)
from pulseops.services.log_watch_offsets import LogWatchOffsetService
from pulseops.services.monitors import MonitorService
from pulseops.services.probing import ProbeService, open_probe_service
from pulseops.services.retention import RetentionService
from pulseops.services.worker_heartbeat import HEARTBEAT_INTERVAL, WorkerHeartbeatService
from pulseops.worker.reconciler import Reconciler
from pulseops.worker.scheduler import JobGuard, add_interval_job, build_scheduler, watch_job_id

logger = logging.getLogger(__name__)

SHUTDOWN_GRACE_SECONDS: Final = 10.0
HEARTBEAT_JOB_ID: Final = "heartbeat"
RECONCILE_JOB_ID: Final = "reconcile"
RETENTION_JOB_ID: Final = "retention"
AUDIT_RETENTION_JOB_ID: Final = "audit_retention"
AUDIT_RECOVERY_JOB_ID: Final = "audit_recovery"
ALERT_DISPATCH_JOB_ID: Final = "alert_dispatch"
RETENTION_INTERVAL: Final = timedelta(days=1)
AUDIT_RECOVERY_INTERVAL: Final = timedelta(minutes=5)
STOP_SIGNALS: Final = (signal.SIGINT, signal.SIGTERM)
# The attribute of the API's ``app.state`` that holds the embedded worker.
EMBEDDED_WORKER_ATTR: Final = "embedded_worker"


class Worker:
    """The scheduler of one process: heartbeat, probe, log-watch, alert and upkeep jobs."""

    def __init__(
        self,
        *,
        settings: Settings,
        session_factory: async_sessionmaker[AsyncSession],
        probes: ProbeService,
        clock: Clock,
        rng: random.Random | None = None,
        outbox: AlertOutboxService | None = None,
    ) -> None:
        self._settings = settings
        self._clock = clock
        self.outbox = outbox  # None: no webhook, so no alert is queued or sent
        # Parsed first: a malformed PULSEOPS_WATCH_PATHS fails before anything starts.
        self._watch_specs = parse_watch_paths(settings.watch_paths)
        self._monitors = MonitorService(session_factory, clock)
        self._audits = AuditService(session_factory, clock, settings)
        self._offsets = LogWatchOffsetService(session_factory, clock)
        self.scheduler = build_scheduler()
        self.guard = JobGuard()
        self.reconciler = Reconciler(self.scheduler, self._monitors, probes, self.guard, clock, rng)
        self.retention = RetentionService(session_factory, clock, settings)
        self.heartbeat = WorkerHeartbeatService(session_factory, clock)
        self.watchers: list[LogWatcher] = []

    async def start(self, *, paused: bool = False) -> None:
        """Reconcile once, add the other jobs, then start scheduling.

        The heartbeat job runs at startup and then every 15 s (§8.7); like any other job, a
        failed beat is logged and never stops the probes. The reconcile job repeats every
        ``reconcile_interval_seconds``. Probe and audit retention run at startup and then daily,
        as two jobs, so that one failing never holds up the other (§13). Interrupted audits are
        ended at startup and then every 5 min (§12.1). With an alert webhook, queued alerts are sent
        at startup, which picks up what the last run left, and then every 5 s (§8.6).

        Each watched log file resumes from its saved offset when it is still the same file and not shorter, restarts at byte 0 after a
        rotation or truncation, and starts at its current end when no offset was saved yet
        (§12.5, ADR-15); it is polled every ``watch_interval_seconds``. An unknown monitor in
        ``PULSEOPS_WATCH_PATHS`` raises ``NotFoundError`` before the scheduler starts. With
        ``paused=True`` no job runs until the scheduler is resumed (tests fire jobs by
        hand).
        """
        targets = await resolve_watch_targets(self._watch_specs, self._monitors)
        for target in targets:
            watch_path_key(target.path)  # an unstorable path fails before the scheduler starts
        self.scheduler.start(paused=True)
        await self.reconciler.sync()
        now = self._clock.now()
        add_interval_job(
            self.scheduler,
            HEARTBEAT_JOB_ID,
            self.guard.wrap(
                "heartbeat",
                partial(self.heartbeat.beat, alert_webhook_configured=self.outbox is not None),
            ),
            interval=HEARTBEAT_INTERVAL,
            first_run=now,
        )
        reconcile_every = timedelta(seconds=self._settings.reconcile_interval_seconds)
        add_interval_job(
            self.scheduler,
            RECONCILE_JOB_ID,
            self.guard.wrap("reconcile", self.reconciler.sync),
            interval=reconcile_every,
            first_run=now + reconcile_every,
        )
        add_interval_job(
            self.scheduler,
            RETENTION_JOB_ID,
            self.guard.wrap("retention", self.retention.prune),
            interval=RETENTION_INTERVAL,
            first_run=now,
        )
        add_interval_job(
            self.scheduler,
            AUDIT_RETENTION_JOB_ID,
            self.guard.wrap("audit_retention", self.retention.prune_audit_reports),
            interval=RETENTION_INTERVAL,
            first_run=now,
        )
        add_interval_job(
            self.scheduler,
            AUDIT_RECOVERY_JOB_ID,
            self.guard.wrap("audit_recovery", self._audits.fail_interrupted),
            interval=AUDIT_RECOVERY_INTERVAL,
            first_run=now,
        )
        if self.outbox is not None:
            add_interval_job(
                self.scheduler,
                ALERT_DISPATCH_JOB_ID,
                self.guard.wrap("alert_dispatch", self.outbox.dispatch_due),
                interval=DISPATCH_INTERVAL,
                first_run=now,
            )
        watch_every = timedelta(seconds=self._settings.watch_interval_seconds)
        for index, target in enumerate(targets):
            watcher = LogWatcher(
                self._audits,
                target,
                max_bytes=self._settings.audit_max_upload_bytes,
                alerts=self.outbox,
                offsets=self._offsets,
            )
            await watcher.start()
            self.watchers.append(watcher)
            add_interval_job(
                self.scheduler,
                watch_job_id(index),
                self.guard.wrap("watch", watcher.poll_once, path=str(target.path)),
                interval=watch_every,
                first_run=now + watch_every,
            )
        if not paused:
            self.scheduler.resume()
        log_event(
            logger,
            "worker.started",
            host=socket.gethostname(),
            pid=os.getpid(),
            jobs=len(self.scheduler.get_jobs()),
        )

    async def stop(self, grace_seconds: float = SHUTDOWN_GRACE_SECONDS) -> None:
        """Stop scheduling, wait up to ``grace_seconds`` for running jobs, cancel the rest.

        A running prune ends after its current batch and an alert dispatch after its current alert,
        so a long backlog never uses the grace up.
        """
        if not self.scheduler.running:
            return
        self.scheduler.pause()
        self.retention.stop()
        if self.outbox is not None:
            self.outbox.stop()
        pending = await self.guard.drain(grace_seconds)
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.wait(pending)
        self.scheduler.shutdown(wait=False)
        await _run_queued_callbacks()
        log_event(logger, "worker.stopped", cancelled=len(pending))


async def _run_queued_callbacks() -> None:
    """Let the callbacks already queued on the loop run.

    ``AsyncIOScheduler.shutdown`` only queues the real shutdown with ``call_soon_threadsafe``.
    A callback queued after it runs after it, so ``scheduler.running`` is ``False`` on return.
    """
    loop = asyncio.get_running_loop()
    done = loop.create_future()
    loop.call_soon(done.set_result, None)
    await done


@asynccontextmanager
async def worker_scope(
    settings: Settings,
    session_factory: async_sessionmaker[AsyncSession],
    clock: Clock,
    *,
    paused: bool = False,
    rng: random.Random | None = None,
) -> AsyncIterator[Worker]:
    """Open the alert outbox and probe HTTP clients, start a worker; stop it, then close them."""
    async with (
        open_alert_outbox(settings, session_factory, clock) as outbox,
        open_probe_service(session_factory, settings, clock, alerts=outbox) as probes,
    ):
        worker = Worker(
            settings=settings,
            session_factory=session_factory,
            probes=probes,
            clock=clock,
            rng=rng,
            outbox=outbox,
        )
        try:
            await worker.start(paused=paused)
            yield worker
        finally:
            await worker.stop()


@contextmanager
def stop_on_signals(
    stop: asyncio.Event, signals: Sequence[signal.Signals] = STOP_SIGNALS
) -> Iterator[None]:
    """Set ``stop`` when one of ``signals`` arrives; restore the previous handlers on exit.

    ``signal.signal`` works on every platform (``loop.add_signal_handler`` does not exist on
    Windows). It must be called from the main thread.
    """
    loop = asyncio.get_running_loop()

    def request_stop(signum: int, frame: FrameType | None) -> None:
        loop.call_soon_threadsafe(stop.set)

    previous = {sig: signal.signal(sig, request_stop) for sig in signals}
    try:
        yield
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, signal.SIG_DFL if handler is None else handler)


async def run_worker(
    settings: Settings,
    *,
    stop: asyncio.Event | None = None,
    clock: Clock | None = None,
    handle_signals: bool = True,
) -> None:
    """Run the worker process until ``stop`` is set; SIGINT and SIGTERM set it.

    Owns the engine, the probe HTTP clients and the scheduler, and closes all three on return.
    """
    stop = stop if stop is not None else asyncio.Event()
    engine = create_engine(settings)
    try:
        with stop_on_signals(stop) if handle_signals else nullcontext():
            async with worker_scope(
                settings,
                create_session_factory(engine),
                clock if clock is not None else SystemClock(),
            ):
                await stop.wait()
    finally:
        await engine.dispose()


class EmbeddedHost(Protocol):
    """What ``start_embedded`` reads from the API's ``app.state``."""

    settings: Settings
    session_factory: async_sessionmaker[AsyncSession]


@dataclass(frozen=True, slots=True)
class EmbeddedWorker:
    """A worker running inside the API process and the exit stack that stops it."""

    worker: Worker
    exit_stack: AsyncExitStack


async def start_embedded(app_state: EmbeddedHost, *, clock: Clock | None = None) -> Worker:
    """Start a worker on the API's session factory; store it on ``app_state`` (§3).

    Only valid with a single API process. Stop it with :func:`stop_embedded`.
    """
    if getattr(app_state, EMBEDDED_WORKER_ATTR, None) is not None:
        msg = "The embedded worker is already running."
        raise RuntimeError(msg)
    async with AsyncExitStack() as stack:
        worker = await stack.enter_async_context(
            worker_scope(
                app_state.settings,
                app_state.session_factory,
                clock if clock is not None else SystemClock(),
            )
        )
        setattr(app_state, EMBEDDED_WORKER_ATTR, EmbeddedWorker(worker, stack.pop_all()))
    return worker


async def stop_embedded(app_state: EmbeddedHost) -> None:
    """Stop the worker that :func:`start_embedded` stored on ``app_state``; a no-op if none."""
    embedded = getattr(app_state, EMBEDDED_WORKER_ATTR, None)
    if not isinstance(embedded, EmbeddedWorker):
        return
    setattr(app_state, EMBEDDED_WORKER_ATTR, None)
    await embedded.exit_stack.aclose()
