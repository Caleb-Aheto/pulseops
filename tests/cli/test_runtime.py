"""Tests for ``pulseops.cli.runtime``: error mapping, verbosity and the async bridge (§9)."""

import logging
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from uuid import uuid4

import pytest
import typer
from typer.models import CommandInfo
from typer.testing import CliRunner

from pulseops.cli.main import app
from pulseops.cli.runtime import CliState, handle_errors, is_verbose, run_async
from pulseops.core.errors import (
    AuditRejectedError,
    ConfigurationError,
    ConflictError,
    DatabaseUnavailableError,
    DomainValidationError,
    NotFoundError,
    PayloadTooLargeError,
    PulseOpsError,
    RateLimitedError,
)

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
_HIDDEN = "_raise-for-tests"


def _plain(text: str) -> str:
    """Strip ANSI escapes so assertions hold when CI sets FORCE_COLOR."""
    return _ANSI.sub("", text)


@pytest.fixture
def runner(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> CliRunner:
    # Run where no developer `.env` can leak into the settings.
    monkeypatch.chdir(tmp_path)
    return CliRunner()


type ErrorFactory = Callable[[], PulseOpsError]


@pytest.fixture
def raise_error() -> Iterator[Callable[[ErrorFactory], None]]:
    """Register a hidden command on the real app that raises the configured error."""
    holder: dict[str, ErrorFactory] = {}

    async def _fail() -> None:
        error = holder["factory"]()
        raise error

    def _command(ctx: typer.Context) -> None:
        typer.echo(f"root-level={logging.getLevelName(logging.getLogger().level)}")
        with handle_errors(ctx):
            run_async(_fail())

    info = CommandInfo(name=_HIDDEN, callback=_command, hidden=True)
    app.registered_commands.append(info)

    def _set(factory: ErrorFactory) -> None:
        holder["factory"] = factory

    yield _set
    app.registered_commands.remove(info)


def test_not_found_exits_3_with_a_red_line_and_no_traceback(
    runner: CliRunner, raise_error: Callable[[ErrorFactory], None]
):
    raise_error(lambda: NotFoundError("monitor", "Monitor 'payments-api' not found."))

    result = runner.invoke(app, [_HIDDEN])

    assert result.exit_code == 3
    stderr = _plain(result.stderr)
    assert stderr == "Error: Monitor 'payments-api' not found. (monitor_not_found)\n"
    assert "Traceback" not in _plain(result.output)


@pytest.mark.parametrize("flag", ["--verbose", "-v"])
def test_not_found_under_verbose_exits_3_and_prints_the_traceback(
    runner: CliRunner, raise_error: Callable[[ErrorFactory], None], flag: str
):
    raise_error(lambda: NotFoundError("monitor"))

    result = runner.invoke(app, [flag, _HIDDEN])

    assert result.exit_code == 3
    stderr = _plain(result.stderr)
    assert "Traceback" in stderr
    assert "NotFoundError" in stderr
    assert stderr.rstrip().endswith("Error: Monitor not found. (monitor_not_found)")


def test_hidden_test_command_is_not_listed_in_help(
    runner: CliRunner, raise_error: Callable[[ErrorFactory], None]
):
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    assert _HIDDEN not in _plain(result.output)


@pytest.mark.parametrize(
    ("factory", "exit_code"),
    [
        (ConfigurationError, 78),
        (lambda: ConflictError("monitor_name_taken"), 4),
        (DomainValidationError, 5),
        (lambda: RateLimitedError(retry_after=30), 6),
        (PayloadTooLargeError, 5),
        (lambda: AuditRejectedError(uuid4()), 7),
        (DatabaseUnavailableError, 8),
        (PulseOpsError, 1),
    ],
)
def test_every_domain_error_maps_to_its_exit_code(
    runner: CliRunner,
    raise_error: Callable[[ErrorFactory], None],
    factory: ErrorFactory,
    exit_code: int,
):
    raise_error(factory)

    result = runner.invoke(app, [_HIDDEN])

    assert result.exit_code == exit_code
    assert f"({factory().code})" in _plain(result.stderr)
    assert "Traceback" not in _plain(result.output)


def test_verbose_sets_debug_logging(runner: CliRunner, raise_error: Callable[[ErrorFactory], None]):
    raise_error(DatabaseUnavailableError)

    quiet = runner.invoke(app, [_HIDDEN])
    verbose = runner.invoke(app, ["--verbose", _HIDDEN])

    assert "root-level=INFO" in quiet.stdout
    assert "root-level=DEBUG" in verbose.stdout


def test_invalid_settings_exit_78_before_any_command(
    runner: CliRunner, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("PULSEOPS_DATABASE_URL", "mysql://root:s3cret@db/pulseops")

    result = runner.invoke(app, ["version"])

    assert result.exit_code == 78
    stderr = _plain(result.stderr)
    assert "(configuration_error)" in stderr
    assert "s3cret" not in _plain(result.output)
    assert "Traceback" not in stderr


def test_handle_errors_lets_other_exceptions_propagate():
    ctx = typer.Context(typer.main.get_command(app), obj=CliState())

    with pytest.raises(KeyError), handle_errors(ctx):
        raise KeyError("not a domain error")


def test_handle_errors_is_silent_on_success():
    ctx = typer.Context(typer.main.get_command(app), obj=CliState())

    with handle_errors(ctx):
        value = 1

    assert value == 1


@pytest.mark.parametrize(
    ("obj", "expected"),
    [(None, False), (CliState(), False), (CliState(verbose=True), True)],
)
def test_is_verbose_reads_the_cli_state(obj: CliState | None, expected: bool):
    ctx = typer.Context(typer.main.get_command(app), obj=obj)

    assert is_verbose(ctx) is expected


def test_run_async_returns_the_coroutine_result():
    async def _answer() -> int:
        return 42

    assert run_async(_answer()) == 42
