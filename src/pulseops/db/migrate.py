"""Programmatic Alembic API over an ``AsyncEngine`` (ARCHITECTURE §6.5).

Migrations ship inside the package, so the Alembic ``Config`` is built in code from
:data:`SCRIPT_LOCATION` and ``pulseops db upgrade`` works from an installed wheel. Commands
run on a connection borrowed from the caller's engine (``config.attributes["connection"]``),
which ``migrations/env.py`` picks up instead of opening its own.
"""

import asyncio
import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy.engine import Connection
from sqlalchemy.exc import InterfaceError, OperationalError
from sqlalchemy.ext.asyncio import AsyncEngine

from pulseops.core.errors import DatabaseUnavailableError
from pulseops.core.logging import log_event

logger = logging.getLogger(__name__)

SCRIPT_LOCATION = "pulseops.db:migrations"

type AlembicCommand = Callable[[Config], None]


def build_config() -> Config:
    """Return an Alembic ``Config`` pointing at the packaged migration scripts."""
    config = Config()
    config.set_main_option("script_location", SCRIPT_LOCATION)
    return config


def head_revision() -> str | None:
    """Return the head revision of the packaged migration scripts."""
    return ScriptDirectory.from_config(build_config()).get_current_head()


@contextmanager
def _database_errors() -> Iterator[None]:
    """Translate driver connectivity errors into ``DatabaseUnavailableError`` (§9.3)."""
    try:
        yield
    except (OperationalError, InterfaceError) as exc:
        # `exc.orig` is the driver's message, without the SQL statement or the URL.
        raise DatabaseUnavailableError(f"Database unavailable: {exc.orig}") from exc


async def run_command(engine: AsyncEngine, alembic_command: AlembicCommand) -> None:
    """Run an Alembic command function in one transaction on a connection from ``engine``."""
    config = build_config()

    def _run(connection: Connection) -> None:
        config.attributes["connection"] = connection
        alembic_command(config)

    with _database_errors():
        async with engine.begin() as connection:
            await connection.run_sync(_run)


async def upgrade(engine: AsyncEngine, revision: str = "head") -> None:
    """Upgrade the database to ``revision`` (default: the head revision)."""
    await run_command(engine, lambda config: command.upgrade(config, revision))
    log_event(logger, "db.upgraded", revision=revision)


async def current_revision(engine: AsyncEngine) -> str | None:
    """Return the revision the database is at, or ``None`` before the first upgrade."""

    def _current(connection: Connection) -> str | None:
        return MigrationContext.configure(connection).get_current_revision()

    with _database_errors():
        async with engine.connect() as connection:
            return await connection.run_sync(_current)


async def is_at_head(engine: AsyncEngine) -> bool:
    """Return whether the database is at the head revision (no pending migrations)."""
    head = await asyncio.to_thread(head_revision)
    return await current_revision(engine) == head
