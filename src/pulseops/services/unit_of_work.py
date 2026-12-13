"""One service call, one transaction (ARCHITECTURE §6.5, §9.3)."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy.exc import InterfaceError, OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pulseops.core.errors import DatabaseUnavailableError


@asynccontextmanager
async def unit_of_work(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncIterator[AsyncSession]:
    """Yield a session inside one transaction; map driver connectivity errors (§9.3)."""
    try:
        async with session_factory() as session, session.begin():
            yield session
    except (OperationalError, InterfaceError) as exc:
        # `exc.orig` is the driver's message, without the SQL statement or the URL.
        raise DatabaseUnavailableError(f"Database unavailable: {exc.orig}") from exc
