"""Async engine and session factory construction (ARCHITECTURE §3, §6.5)."""

import asyncio
import sqlite3
from typing import Any

import aiosqlite
from sqlalchemy import event
from sqlalchemy.engine.interfaces import DBAPIConnection
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine as _create_async_engine,
)
from sqlalchemy.pool import ConnectionPoolEntry

from pulseops.core.config import Settings

# Applied to every new SQLite connection so the API and the worker can share one file (§3).
SQLITE_PRAGMAS: tuple[str, ...] = (
    "PRAGMA journal_mode=WAL",
    "PRAGMA busy_timeout=5000",
    "PRAGMA foreign_keys=ON",
    "PRAGMA synchronous=NORMAL",
)

POSTGRES_POOL_SIZE = 5
POSTGRES_MAX_OVERFLOW = 10


def _set_sqlite_pragmas(
    dbapi_connection: DBAPIConnection, connection_record: ConnectionPoolEntry
) -> None:
    """Run :data:`SQLITE_PRAGMAS` on a freshly opened SQLite connection."""
    cursor = dbapi_connection.cursor()
    try:
        for pragma in SQLITE_PRAGMAS:
            cursor.execute(pragma)
    finally:
        cursor.close()


async def _connect_sqlite(
    *args: Any,  # noqa: ANN401 - forwarded unchanged from SQLAlchemy to aiosqlite.connect()
    **kwargs: Any,  # noqa: ANN401 - forwarded unchanged from SQLAlchemy to aiosqlite.connect()
) -> aiosqlite.Connection:
    """Open an aiosqlite connection; after a failed open, wait for its worker thread to stop.

    aiosqlite 0.22 stops the worker after a failed connect without awaiting it. If the event
    loop then closes first (``asyncio.run`` in the CLI), the worker's last callback raises
    ``RuntimeError: Event loop is closed`` in its thread (omnilib/aiosqlite#394, §6.5).
    """
    # TODO(#21): drop this creator once an aiosqlite release includes omnilib/aiosqlite#397.
    connection = aiosqlite.connect(*args, **kwargs)
    # SQLAlchemy marks the worker as a daemon for its default creator; keep that behaviour.
    worker = connection._thread  # private: aiosqlite exposes no public handle to the worker
    worker.daemon = True
    try:
        return await connection
    except sqlite3.Error:
        # The failed connect has already queued the worker's stop; it exits promptly.
        await asyncio.to_thread(worker.join)
        raise


def create_engine(settings: Settings) -> AsyncEngine:
    """Build the process-wide ``AsyncEngine`` for ``settings.database_url``.

    The URL is already normalised to an async driver by ``Settings`` (§6.5).
    """
    url = settings.database_url
    if url.startswith("sqlite"):
        # `async_creator_fn` is how SQLAlchemy's aiosqlite adapter takes a custom connect
        # function while still applying the URL's own connect arguments.
        engine = _create_async_engine(
            url, echo=settings.db_echo, connect_args={"async_creator_fn": _connect_sqlite}
        )
        event.listen(engine.sync_engine, "connect", _set_sqlite_pragmas)
        return engine
    return _create_async_engine(
        url,
        echo=settings.db_echo,
        pool_pre_ping=True,
        pool_size=POSTGRES_POOL_SIZE,
        max_overflow=POSTGRES_MAX_OVERFLOW,
    )


def create_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Return the session factory; one ``session.begin()`` block is one unit of work."""
    return async_sessionmaker(engine, expire_on_commit=False)
