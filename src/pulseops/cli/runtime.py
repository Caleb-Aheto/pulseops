"""Glue between Typer commands and async services (ARCHITECTURE §9.3, §11).

Commands call services in-process through :func:`run_async`, inside :func:`handle_errors`,
which turns a ``PulseOpsError`` into a red one-line message on stderr and its exit code.
"""

import asyncio
import logging
from collections.abc import AsyncIterator, Coroutine, Iterator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from typing import Any

import typer
from pydantic import BaseModel, ValidationError
from rich.console import Console
from rich.text import Text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pulseops.core.config import get_settings
from pulseops.core.errors import DomainValidationError, PulseOpsError
from pulseops.core.logging import configure_logging
from pulseops.db.engine import create_engine, create_session_factory

err_console = Console(stderr=True)


@dataclass(frozen=True, slots=True)
class CliState:
    """Global options shared with every sub-command through ``typer.Context.obj``."""

    verbose: bool = False


def is_verbose(ctx: typer.Context) -> bool:
    """Return whether the global ``--verbose`` flag is set for this invocation."""
    state = ctx.find_object(CliState)
    return state is not None and state.verbose


def run_async[T](coro: Coroutine[Any, Any, T]) -> T:
    """Run ``coro`` to completion on a fresh event loop and return its result."""
    return asyncio.run(coro)


@contextmanager
def handle_errors(ctx: typer.Context) -> Iterator[None]:
    """Map a ``PulseOpsError`` to a red stderr line and its exit code (ARCHITECTURE §9.1).

    The traceback is printed only under ``--verbose``.
    """
    try:
        yield
    except PulseOpsError as exc:
        if is_verbose(ctx):
            err_console.print_exception()
        err_console.print(Text(f"Error: {exc.detail} ({exc.code})", style="red"), soft_wrap=True)
        raise typer.Exit(code=exc.exit_code) from exc


@asynccontextmanager
async def session_factory_scope() -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """Yield a session factory on a fresh engine for one command; dispose it afterwards."""
    engine = create_engine(get_settings())
    try:
        yield create_session_factory(engine)
    finally:
        await engine.dispose()


def build_model[M: BaseModel](model: type[M], values: dict[str, object]) -> M:
    """Validate command-line ``values`` as ``model``; failures exit 5 (``validation_error``).

    Error messages never echo the input: a rejected URL may carry credentials.
    """
    try:
        return model.model_validate(values)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(part) for part in error['loc']) or 'input'}: "
            f"{error['msg'].removeprefix('Value error, ')}"
            for error in exc.errors(include_input=False, include_url=False)
        )
        raise DomainValidationError(f"Invalid input: {problems}") from None


def configure_cli_logging(*, verbose: bool) -> None:
    """Configure logging from the settings; ``--verbose`` forces ``DEBUG``."""
    configure_logging(get_settings(), level=logging.DEBUG if verbose else None)
