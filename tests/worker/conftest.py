"""Fixtures shared by the worker tests: real services, a paused scheduler and log helpers."""

import asyncio
import random
from collections.abc import AsyncIterator, Iterator
from datetime import datetime

import httpx
import pytest
import respx
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from tests.conftest import FrozenClock

from pulseops.core.config import Settings
from pulseops.schemas.monitors import MonitorCreate, MonitorRead
from pulseops.services.monitors import MonitorService
from pulseops.services.probing import ProbeService, open_probe_service
from pulseops.worker.scheduler import JobGuard, build_scheduler

SEED = 8

type SessionFactory = async_sessionmaker[AsyncSession]


def url_of(name: str) -> str:
    """The URL the monitor called ``name`` probes."""
    return f"https://{name}.example.test/health"


async def create_monitor(monitors: MonitorService, name: str, **values: object) -> MonitorRead:
    """Create a monitor called ``name`` through the real service."""
    data = MonitorCreate.model_validate({"name": name, "url": url_of(name)} | values)
    return await monitors.create(data)


def log_records(caplog: pytest.LogCaptureFixture, event: str) -> list[dict[str, object]]:
    """The structured fields of every captured ``event`` record."""
    return [
        dict(record.pulseops_fields)
        for record in caplog.records
        if getattr(record, "event", None) == event
    ]


async def fire_due(scheduler: AsyncIOScheduler, now: datetime) -> list[str]:
    """Run every job due at ``now`` by hand, oldest first, then move each to its next run.

    This stands in for the scheduler's own loop, so tests never wait for wall-clock time.
    """
    fired: list[str] = []
    for job in sorted(scheduler.get_jobs(), key=lambda job: job.next_run_time):
        if job.next_run_time > now:
            continue
        await job.func(*job.args, **job.kwargs)
        fired.append(job.id)
        if scheduler.get_job(job.id) is not None:  # the reconcile job may have removed it
            scheduler.modify_job(
                job.id, next_run_time=job.trigger.get_next_fire_time(job.next_run_time, now)
            )
    return fired


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    """A respx router that fails on any unmocked request; every monitored URL answers 200."""
    with respx.mock(assert_all_mocked=True, assert_all_called=False) as mock:
        mock.get(url__regex=r"^https://[a-z-]+\.example\.test/health$").mock(
            return_value=httpx.Response(200)
        )
        yield mock


@pytest.fixture
def monitors(session_factory: SessionFactory, frozen_clock: FrozenClock) -> MonitorService:
    return MonitorService(session_factory, frozen_clock)


@pytest.fixture
async def probes(
    session_factory: SessionFactory, settings: Settings, frozen_clock: FrozenClock
) -> AsyncIterator[ProbeService]:
    async with open_probe_service(session_factory, settings, frozen_clock) as service:
        yield service


@pytest.fixture
def rng() -> random.Random:
    return random.Random(SEED)


@pytest.fixture
def guard() -> JobGuard:
    return JobGuard()


@pytest.fixture
async def scheduler() -> AsyncIterator[AsyncIOScheduler]:
    """A scheduler started with ``paused=True``: jobs only run when a test fires them."""
    scheduler = build_scheduler()
    scheduler.start(paused=True)
    yield scheduler
    scheduler.shutdown(wait=False)
    await asyncio.sleep(0)  # a yield, not a delay: lets the queued shutdown callback run
