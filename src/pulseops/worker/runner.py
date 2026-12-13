"""Worker lifecycle: start, run until stopped, shut down gracefully (ARCHITECTURE §3, §11, ADR-2).

``run_worker`` is the ``pulseops worker`` process: it owns the engine, the two probe HTTP clients
and the scheduler, and stops on SIGINT/SIGTERM. ``start_embedded``/``stop_embedded`` run the
same worker inside the API process on the API's session factory (``serve --embedded-worker``).

Shutdown stops scheduling new runs, waits at most ``SHUTDOWN_GRACE_SECONDS`` for running jobs,
cancels the rest, and only then closes the HTTP clients and the engine.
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
from types import FrameType
from typing import Final, Protocol

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pulseops.core.clock import Clock, SystemClock
from pulseops.core.config import Settings
from pulseops.core.logging import log_event
from pulseops.db.engine import create_engine, create_session_factory
from pulseops.services.monitors import MonitorService
from pulseops.services.probing import ProbeService, open_probe_service
from pulseops.services.retention import RetentionService
from pulseops.worker.reconciler import Reconciler
from pulseops.worker.scheduler import JobGuard, add_interval_job, build_scheduler

logger = logging.getLogger(__name__)

SHUTDOWN_GRACE_SECONDS: Final = 10.0
RECONCILE_JOB_ID: Final = "reconcile"
RETENTION_JOB_ID: Final = "retention"
RETENTION_INTERVAL: Final = timedelta(days=1)
STOP_SIGNALS: Final = (signal.SIGINT, signal.SIGTERM)
# The attribute of the API's ``app.state`` that holds the embedded worker.
EMBEDDED_WORKER_ATTR: Final = "embedded_worker"


class Worker:
    """The scheduler, its probe jobs and the reconcile and retention jobs of one process."""

    def __init__(
        self,
        *,
        settings: Settings,
        session_factory: async_sessionmaker[AsyncSession],
        probes: ProbeService,
        clock: Clock,
        rng: random.Random | None = None,
    ) -> None:
        self._settings = settings
        self._clock = clock
        self.scheduler = build_scheduler()
        self.guard = JobGuard()
        self.reconciler = Reconciler(
            self.scheduler, MonitorService(session_factory, clock), probes, self.guard, clock, rng
        )
        self.retention = RetentionService(session_factory, clock, settings)

    async def start(self, *, paused: bool = False) -> None:
        """Reconcile once, add the reconcile and retention jobs, then start scheduling.

        The reconcile job repeats every ``reconcile_interval_seconds``. Retention runs at
        startup and then daily. With ``paused=True`` no job runs until the scheduler is
        resumed (tests fire jobs by hand).
        """
        self.scheduler.start(paused=True)
        await self.reconciler.sync()
        now = self._clock.now()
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
        """Stop scheduling, wait up to ``grace_seconds`` for running jobs, cancel the rest."""
        if not self.scheduler.running:
            return
        self.scheduler.pause()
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
    """Open the probe HTTP clients, start a worker, and stop it (then close them) on exit."""
    async with open_probe_service(session_factory, settings, clock) as probes:
        worker = Worker(
            settings=settings, session_factory=session_factory, probes=probes, clock=clock, rng=rng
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
