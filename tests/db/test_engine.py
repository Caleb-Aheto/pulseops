"""Tests for engine and session-factory construction (ARCHITECTURE §3, §6.5)."""

from pathlib import Path

from sqlalchemy import inspect, text
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession, async_sessionmaker
from sqlalchemy.pool import AsyncAdaptedQueuePool

from pulseops.core.config import Settings
from pulseops.db.engine import (
    POSTGRES_MAX_OVERFLOW,
    POSTGRES_POOL_SIZE,
    create_engine,
)
from pulseops.db.models import Monitor


async def _pragma(connection: AsyncConnection, statement: str) -> object:
    return (await connection.execute(text(statement))).scalar_one()


async def test_sqlite_connections_have_foreign_keys_and_wal(tmp_path: Path):
    # Always SQLite, even in the Postgres CI job: the pragmas are SQLite-specific.
    url = f"sqlite+aiosqlite:///{(tmp_path / 'pragmas.db').as_posix()}"
    engine = create_engine(Settings(_env_file=None, database_url=url))
    try:
        # Two simultaneous connections: the `connect` event must configure each new one.
        async with engine.connect() as first, engine.connect() as second:
            for connection in (first, second):
                assert await _pragma(connection, "PRAGMA foreign_keys") == 1
                assert str(await _pragma(connection, "PRAGMA journal_mode")).lower() == "wal"
                assert await _pragma(connection, "PRAGMA busy_timeout") == 5000
                assert await _pragma(connection, "PRAGMA synchronous") == 1  # NORMAL
    finally:
        await engine.dispose()


async def test_engine_echo_follows_settings(tmp_path: Path):
    url = f"sqlite+aiosqlite:///{(tmp_path / 'echo.db').as_posix()}"
    engine = create_engine(Settings(_env_file=None, database_url=url, db_echo=True))
    try:
        assert engine.echo is True
        assert engine.dialect.driver == "aiosqlite"
    finally:
        await engine.dispose()


async def test_postgres_engine_uses_pre_ping_and_a_bounded_pool():
    # Building the engine opens no connection, so this host is never contacted.
    settings = Settings(_env_file=None, database_url="postgresql://pulseops@db.invalid/pulseops")
    engine = create_engine(settings)
    try:
        pool = engine.sync_engine.pool
        assert engine.dialect.driver == "asyncpg"
        assert isinstance(pool, AsyncAdaptedQueuePool)
        assert pool.size() == POSTGRES_POOL_SIZE == 5
        assert pool._max_overflow == POSTGRES_MAX_OVERFLOW == 10
        assert pool._pre_ping is True
    finally:
        await engine.dispose()


async def test_session_factory_does_not_expire_objects_on_commit(
    session_factory: async_sessionmaker[AsyncSession],
):
    monitor = Monitor(name="checkout", url="https://checkout.example.test/")

    async with session_factory() as session, session.begin():
        session.add(monitor)

    # An expired attribute would need a lazy load here, which fails outside the greenlet.
    assert not inspect(monitor).expired_attributes
    assert monitor.name == "checkout"
