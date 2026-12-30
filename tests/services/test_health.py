"""Tests for the readiness check behind ``/readyz`` (ARCHITECTURE §9.3)."""

from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine
from tests.conftest import FROZEN_START, FrozenClock, sqlite_url

from pulseops.core.config import Settings
from pulseops.core.errors import DatabaseUnavailableError
from pulseops.db import migrate
from pulseops.db.engine import create_engine, create_session_factory
from pulseops.domain.enums import WorkerState
from pulseops.services.health import (
    DATABASE_UNAVAILABLE,
    MIGRATIONS_PENDING,
    Readiness,
    check_readiness,
)
from pulseops.services.worker_heartbeat import WorkerHeartbeatService, WorkerLiveness


def heartbeat(engine: AsyncEngine, clock: FrozenClock) -> WorkerHeartbeatService:
    return WorkerHeartbeatService(create_session_factory(engine), clock)


async def test_an_unmigrated_database_is_not_ready_with_migrations_pending(
    empty_engine: AsyncEngine, frozen_clock: FrozenClock
):
    readiness = await check_readiness(empty_engine, heartbeat(empty_engine, frozen_clock))

    assert not readiness.ready
    assert readiness.revision is None
    assert readiness.problem is not None
    assert readiness.problem.code == MIGRATIONS_PENDING
    assert readiness.problem.detail == (
        f"Database is at revision base; expected {migrate.head_revision()}."
    )


async def test_a_database_at_head_is_ready_whatever_the_worker_state(
    empty_engine: AsyncEngine, frozen_clock: FrozenClock
):
    await migrate.upgrade(empty_engine)
    beats = heartbeat(empty_engine, frozen_clock)
    head = migrate.head_revision()

    never = await check_readiness(empty_engine, beats)
    await beats.beat()
    later = frozen_clock.advance(61)
    stale = await check_readiness(empty_engine, beats)

    assert never == Readiness(head, worker=WorkerLiveness(WorkerState.NEVER, None, FROZEN_START))
    assert stale == Readiness(head, worker=WorkerLiveness(WorkerState.STALE, FROZEN_START, later))
    assert never.ready
    assert stale.ready


async def test_losing_the_database_while_reading_the_heartbeat_is_not_ready(
    empty_engine: AsyncEngine, frozen_clock: FrozenClock, monkeypatch: pytest.MonkeyPatch
):
    await migrate.upgrade(empty_engine)
    beats = heartbeat(empty_engine, frozen_clock)

    async def lost(self: WorkerHeartbeatService) -> WorkerLiveness:
        raise DatabaseUnavailableError("The database is not reachable.")

    monkeypatch.setattr(WorkerHeartbeatService, "liveness", lost)
    readiness = await check_readiness(empty_engine, beats)

    assert not readiness.ready
    assert readiness.problem is not None
    assert readiness.problem.code == DATABASE_UNAVAILABLE


async def test_an_unreachable_database_is_not_ready_and_never_raises(
    tmp_path: Path, frozen_clock: FrozenClock
):
    settings = Settings(
        _env_file=None, env="test", database_url=sqlite_url(tmp_path / "missing" / "x.db")
    )
    engine = create_engine(settings)
    try:
        readiness = await check_readiness(engine, heartbeat(engine, frozen_clock))
    finally:
        await engine.dispose()

    assert not readiness.ready
    assert readiness.revision is None
    assert readiness.problem is not None
    assert readiness.problem.code == DATABASE_UNAVAILABLE
    assert str(tmp_path) not in readiness.problem.detail  # never the URL
