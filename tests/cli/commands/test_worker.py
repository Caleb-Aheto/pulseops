"""Tests for ``pulseops worker`` (ARCHITECTURE §11): wiring and exit codes (§9.1)."""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from pulseops.cli.commands import worker
from pulseops.cli.main import app
from pulseops.core.config import Settings


@pytest.fixture
def runner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CliRunner:
    """A runner pointed at a fresh (un-migrated) SQLite file, away from any developer ``.env``."""
    monkeypatch.chdir(tmp_path)
    database = tmp_path / "worker.db"
    monkeypatch.setenv("PULSEOPS_DATABASE_URL", f"sqlite:///{database.as_posix()}")
    return CliRunner()


def test_worker_runs_the_worker_with_the_process_settings_and_exits_zero(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    calls: list[Settings] = []

    async def fake_run_worker(settings: Settings) -> None:
        calls.append(settings)

    monkeypatch.setattr(worker, "run_worker", fake_run_worker)

    result = runner.invoke(app, ["worker"])

    assert result.exit_code == 0, result.output
    [settings] = calls
    assert settings.database_url == f"sqlite+aiosqlite:///{(tmp_path / 'worker.db').as_posix()}"


def test_worker_on_an_unmigrated_database_exits_8_database_unavailable(runner: CliRunner):
    result = runner.invoke(app, ["worker"])

    assert result.exit_code == 8, result.output
    assert "(database_unavailable)" in result.stderr


def test_help_lists_the_worker_command(runner: CliRunner):
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "worker" in result.stdout
