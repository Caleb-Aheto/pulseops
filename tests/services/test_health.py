"""Tests for the readiness check behind ``/readyz`` (ARCHITECTURE §9.3)."""

from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncEngine
from tests.conftest import sqlite_url

from pulseops.core.config import Settings
from pulseops.db import migrate
from pulseops.db.engine import create_engine
from pulseops.services.health import (
    DATABASE_UNAVAILABLE,
    MIGRATIONS_PENDING,
    Readiness,
    check_readiness,
)


async def test_an_unmigrated_database_is_not_ready_with_migrations_pending(
    empty_engine: AsyncEngine,
):
    readiness = await check_readiness(empty_engine)

    assert not readiness.ready
    assert readiness.revision is None
    assert readiness.problem is not None
    assert readiness.problem.code == MIGRATIONS_PENDING
    assert readiness.problem.detail == (
        f"Database is at revision base; expected {migrate.head_revision()}."
    )


async def test_a_database_at_head_is_ready_and_reports_its_revision(empty_engine: AsyncEngine):
    await migrate.upgrade(empty_engine)

    readiness = await check_readiness(empty_engine)

    assert readiness == Readiness(revision=migrate.head_revision())
    assert readiness.ready


async def test_an_unreachable_database_is_not_ready_and_never_raises(tmp_path: Path):
    settings = Settings(
        _env_file=None, env="test", database_url=sqlite_url(tmp_path / "missing" / "x.db")
    )
    engine = create_engine(settings)
    try:
        readiness = await check_readiness(engine)
    finally:
        await engine.dispose()

    assert not readiness.ready
    assert readiness.revision is None
    assert readiness.problem is not None
    assert readiness.problem.code == DATABASE_UNAVAILABLE
    assert str(tmp_path) not in readiness.problem.detail  # never the URL
