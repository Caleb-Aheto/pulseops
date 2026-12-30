"""Tests for ``pulseops db upgrade`` and ``pulseops db current`` (ARCHITECTURE §11)."""

import asyncio
import re
from pathlib import Path

import pytest
from sqlalchemy import inspect
from typer.testing import CliRunner

from pulseops.cli.main import app
from pulseops.core.config import Settings
from pulseops.db import migrate
from pulseops.db.engine import create_engine

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture
def database_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the CLI's settings at a not-yet-existing SQLite file."""
    path = tmp_path / "cli.db"
    monkeypatch.setenv("PULSEOPS_DATABASE_URL", f"sqlite:///{path.as_posix()}")
    return path


def _plain(text: str) -> str:
    """Strip ANSI escapes so assertions hold when CI sets FORCE_COLOR."""
    return _ANSI.sub("", text)


def _table_names(path: Path) -> set[str]:
    async def _inspect() -> set[str]:
        engine = create_engine(
            Settings(_env_file=None, database_url=f"sqlite:///{path.as_posix()}")
        )
        try:
            async with engine.connect() as connection:
                names = await connection.run_sync(lambda sync: inspect(sync).get_table_names())
        finally:
            await engine.dispose()
        return set(names)

    return asyncio.run(_inspect())


def test_db_upgrade_creates_all_tables_and_current_prints_head(
    runner: CliRunner, database_file: Path
):
    head = migrate.head_revision()
    assert head is not None
    assert not database_file.exists()

    upgraded = runner.invoke(app, ["db", "upgrade"])

    assert upgraded.exit_code == 0, upgraded.output
    assert f"Database upgraded to {head} (head)." in _plain(upgraded.stdout)
    assert _table_names(database_file) == {
        "alembic_version",
        "monitors",
        "probe_runs",
        "incidents",
        "audit_reports",
        "alert_deliveries",
        "alert_outbox",
        "log_watch_offsets",
        "worker_heartbeats",
    }

    current = runner.invoke(app, ["db", "current"])

    assert current.exit_code == 0, current.output
    assert _plain(current.stdout).strip() == f"{head} (head)"


def test_db_upgrade_accepts_an_explicit_revision(runner: CliRunner, database_file: Path):
    head = migrate.head_revision()
    assert head is not None

    result = runner.invoke(app, ["db", "upgrade", "--revision", head])

    assert result.exit_code == 0, result.output
    assert f"Database upgraded to {head} (head)." in _plain(result.stdout)


def test_db_current_on_an_empty_database_prints_base(runner: CliRunner, database_file: Path):
    result = runner.invoke(app, ["db", "current"])

    assert result.exit_code == 0, result.output
    assert _plain(result.stdout).strip() == "base (no migrations applied)"


def test_db_upgrade_exits_8_when_the_database_is_unavailable(
    runner: CliRunner, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # The connect succeeds and the first write fails with OperationalError. A missing directory
    # would fail the connect instead, whose aiosqlite cleanup used to race the loop (#21).
    read_only = tmp_path / "read-only.db"
    read_only.touch()
    monkeypatch.setenv(
        "PULSEOPS_DATABASE_URL", f"sqlite:///file:{read_only.as_posix()}?mode=ro&uri=true"
    )

    result = runner.invoke(app, ["db", "upgrade"])

    assert result.exit_code == 8, result.output
    assert "(database_unavailable)" in _plain(result.stderr)
    assert result.stdout == ""
