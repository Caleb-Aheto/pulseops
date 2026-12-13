"""``pulseops db``: run Alembic migrations programmatically (ARCHITECTURE §3, §11)."""

from typing import Annotated

import typer
from rich.console import Console

from pulseops.cli.runtime import handle_errors, run_async
from pulseops.core.config import Settings, get_settings
from pulseops.db import migrate
from pulseops.db.engine import create_engine

app = typer.Typer(name="db", help="Manage the database schema.", no_args_is_help=True)

console = Console()


async def _upgrade(settings: Settings, revision: str) -> str | None:
    """Upgrade to ``revision`` and return the revision the database ends up at."""
    engine = create_engine(settings)
    try:
        await migrate.upgrade(engine, revision)
        return await migrate.current_revision(engine)
    finally:
        await engine.dispose()


async def _current(settings: Settings) -> str | None:
    """Return the database's current revision."""
    engine = create_engine(settings)
    try:
        return await migrate.current_revision(engine)
    finally:
        await engine.dispose()


def _describe(revision: str | None) -> str:
    """Render a revision id, marking the head revision and the empty (base) state."""
    if revision is None:
        return "base (no migrations applied)"
    return f"{revision} (head)" if revision == migrate.head_revision() else revision


@app.command("upgrade")
def upgrade_command(
    ctx: typer.Context,
    revision: Annotated[
        str, typer.Option("--revision", help="Target Alembic revision.", show_default=True)
    ] = "head",
) -> None:
    """Upgrade the database schema (run once per deploy, before the API and worker)."""
    with handle_errors(ctx):
        settings = get_settings()
        current = run_async(_upgrade(settings, revision))
    console.print(f"Database upgraded to {_describe(current)}.", highlight=False, markup=False)


@app.command("current")
def current_command(ctx: typer.Context) -> None:
    """Print the database's current schema revision."""
    with handle_errors(ctx):
        current = run_async(_current(get_settings()))
    console.print(_describe(current), highlight=False, markup=False)
