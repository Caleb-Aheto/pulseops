"""Root Typer application: the ``pulseops`` console entry point (ARCHITECTURE §11)."""

from dataclasses import dataclass
from typing import Annotated

import typer
from rich.console import Console

from pulseops import __version__

app = typer.Typer(
    name="pulseops",
    help="Self-hosted service telemetry, log audit and synthetic uptime engine.",
    no_args_is_help=True,
)

console = Console()


@dataclass(frozen=True, slots=True)
class CliState:
    """Global options shared with every sub-command through ``typer.Context.obj``."""

    verbose: bool = False


def _print_version() -> None:
    """Print the installed package version, unstyled, as the only output line."""
    console.print(__version__, highlight=False, markup=False, emoji=False)


def _version_callback(value: bool) -> None:
    """Handle the eager ``--version`` option: print the version and stop parsing."""
    if value:
        _print_version()
        raise typer.Exit


@app.callback()
def main(
    ctx: typer.Context,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Enable verbose (DEBUG) output."),
    ] = False,
    # Handled entirely by the eager callback; declared here so it appears in --help.
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            help="Print the version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """Service telemetry, log audit and synthetic uptime engine."""
    ctx.obj = CliState(verbose=verbose)


@app.command("version")
def version_command() -> None:
    """Print the version."""
    _print_version()
