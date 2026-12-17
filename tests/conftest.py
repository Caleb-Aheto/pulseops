"""Shared fixtures: a frozen clock, database fixtures and per-test isolation of settings/logging.

Database fixtures use a new SQLite file under ``tmp_path`` per test. When
``PULSEOPS_TEST_DATABASE_URL`` is set (the ``test-postgres`` CI job), they use that database
instead and wipe its schema at the start of every test.
"""

import asyncio
import logging
import os
import ssl
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import MetaData, Table
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from pulseops.core.config import Settings, get_settings
from pulseops.db import models  # noqa: F401 - registers every table on Base.metadata
from pulseops.db.base import Base
from pulseops.db.engine import create_engine, create_session_factory
from pulseops.probes import tls

FROZEN_START = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)

TEST_DATABASE_URL_VARIABLE = "PULSEOPS_TEST_DATABASE_URL"

# Variables a CI job may set for the test harness itself; they are not `Settings` fields.
_HARNESS_VARIABLES = frozenset({TEST_DATABASE_URL_VARIABLE})


class FrozenClock:
    """A ``Clock`` that only moves when a test calls :meth:`advance`."""

    def __init__(self, start: datetime = FROZEN_START) -> None:
        if start.utcoffset() != timedelta(0):
            msg = "FrozenClock needs an aware UTC start time"
            raise ValueError(msg)
        self._now = start.astimezone(UTC)

    def now(self) -> datetime:
        """Return the frozen instant (aware UTC)."""
        return self._now

    def advance(self, seconds: float) -> datetime:
        """Move the clock forward by ``seconds`` and return the new instant."""
        self._now += timedelta(seconds=seconds)
        return self._now


@pytest.fixture
def frozen_clock() -> FrozenClock:
    """A clock frozen at ``FROZEN_START``."""
    return FrozenClock()


@pytest.fixture(autouse=True)
def _isolate_settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Hide the developer's ``PULSEOPS_*`` variables and reset the settings cache."""
    for name in os.environ:
        if name.upper().startswith("PULSEOPS_") and name.upper() not in _HARNESS_VARIABLES:
            monkeypatch.delenv(name)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


async def refuse_tls_connection(
    host: str, port: int, *, ssl: ssl.SSLContext, server_hostname: str
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Stands in for the TLS inspector's connector: tests never touch the network (§16)."""
    msg = f"no real network in tests: refused TLS connection to {host}:{port}"
    raise ConnectionRefusedError(msg)


@pytest.fixture(autouse=True)
def _no_real_tls_connections(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make every ``TlsInspector`` without an injected connector fail to connect.

    Scheduled probes of ``https`` monitors inspect the certificate (§7.3); respx mocks only
    httpx, so the inspector's own connector is refused here. A test that needs a certificate
    patches ``pulseops.probes.tls.open_tls_connection`` or injects ``open_connection``.
    """
    monkeypatch.setattr(tls, "open_tls_connection", refuse_tls_connection)


@pytest.fixture(autouse=True)
def _restore_root_logging() -> Iterator[None]:
    """Undo any ``configure_logging`` call a test (or a CLI invocation) made."""
    root = logging.getLogger()
    handlers, level = list(root.handlers), root.level
    yield
    for handler in [h for h in root.handlers if h not in handlers]:
        root.removeHandler(handler)
        handler.close()
    root.setLevel(level)


def sqlite_url(path: Path) -> str:
    """Return an async SQLite URL for the database file at ``path``."""
    return f"sqlite+aiosqlite:///{path.as_posix()}"


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    """Test settings on a fresh SQLite file, or on ``PULSEOPS_TEST_DATABASE_URL`` when set."""
    url = os.environ.get(TEST_DATABASE_URL_VARIABLE) or sqlite_url(tmp_path / "pulseops-test.db")
    return Settings(_env_file=None, env="test", database_url=url)


def _drop_everything(connection: Connection) -> None:
    """Drop the model tables and Alembic's bookkeeping table, if present."""
    Base.metadata.drop_all(connection)
    Table("alembic_version", MetaData()).drop(connection, checkfirst=True)


@pytest.fixture
async def empty_engine(settings: Settings) -> AsyncIterator[AsyncEngine]:
    """An engine on an empty database (a new SQLite file, or a wiped shared PostgreSQL)."""
    engine = create_engine(settings)
    try:
        if engine.dialect.name != "sqlite":
            async with engine.begin() as connection:
                await connection.run_sync(_drop_everything)
        yield engine
    finally:
        await engine.dispose()


@pytest.fixture
async def engine(empty_engine: AsyncEngine) -> AsyncEngine:
    """An engine whose database has every table, created from the models (tests only)."""
    async with empty_engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    return empty_engine


@pytest.fixture
def session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """The production session factory bound to the test engine."""
    return create_session_factory(engine)


@pytest.fixture
async def session(session_factory: async_sessionmaker[AsyncSession]) -> AsyncIterator[AsyncSession]:
    """One open session; tests flush to hit the database and constraints."""
    async with session_factory() as session:
        yield session
