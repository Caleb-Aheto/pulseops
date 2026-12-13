"""Tests for the root Typer application (ARCHITECTURE §11)."""

import importlib.metadata
import re

import pytest
import typer
from typer.testing import CliRunner

from pulseops.cli.main import CliState, app, main

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


def _plain(text: str) -> str:
    """Strip ANSI escapes so assertions hold when CI sets FORCE_COLOR."""
    return _ANSI.sub("", text)


def _expected_version_line() -> str:
    return f"{importlib.metadata.version('pulseops')}\n"


def test_help_exits_zero_and_lists_version_command(runner: CliRunner):
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0, result.output
    output = _plain(result.output)
    assert "Usage:" in output
    assert re.search(r"^\W*version\s+Print the version\.", output, re.MULTILINE), output
    group = typer.main.get_command(app)
    assert isinstance(group, typer.core.TyperGroup)
    assert "version" in group.commands


def test_no_args_prints_help(runner: CliRunner):
    result = runner.invoke(app, [])

    # Click >= 8.2 treats a missing command as a usage error: exit 2 per ARCHITECTURE §9.1.
    assert result.exit_code == 2
    output = _plain(result.output)
    assert "Usage:" in output
    assert re.search(r"^\W*version\s+Print the version\.", output, re.MULTILINE), output


def test_version_command_prints_exact_package_version(runner: CliRunner):
    result = runner.invoke(app, ["version"])

    assert result.exit_code == 0, result.output
    assert result.output == _expected_version_line()


def test_version_option_prints_exact_package_version(runner: CliRunner):
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0, result.output
    assert result.output == _expected_version_line()


def test_version_option_is_eager_and_skips_the_command(runner: CliRunner):
    result = runner.invoke(app, ["--version", "version"])

    assert result.exit_code == 0, result.output
    assert result.output == _expected_version_line()


@pytest.mark.parametrize("flag", ["--verbose", "-v"])
def test_global_verbose_flag_is_accepted_before_a_command(runner: CliRunner, flag: str):
    result = runner.invoke(app, [flag, "version"])

    assert result.exit_code == 0, result.output
    assert result.output == _expected_version_line()


@pytest.mark.parametrize("verbose", [True, False])
def test_callback_stores_verbose_flag_on_context(verbose: bool):
    ctx = typer.Context(typer.main.get_command(app))

    main(ctx, verbose=verbose)

    assert ctx.obj == CliState(verbose=verbose)


def test_unknown_command_exits_with_usage_error(runner: CliRunner):
    result = runner.invoke(app, ["no-such-command"])

    assert result.exit_code == 2
