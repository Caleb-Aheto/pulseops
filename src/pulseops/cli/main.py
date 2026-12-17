"""Root Typer application: the ``pulseops`` console entry point (ARCHITECTURE §11)."""

from typing import Annotated

import typer
from rich.console import Console

from pulseops import __version__
from pulseops.cli.commands import alert, audit, db, incident, monitor, serve, worker
from pulseops.cli.runtime import CliState, configure_cli_logging, handle_errors

app = typer.Typer(
    name="pulseops",
    help="Self-hosted service telemetry, log audit and synthetic uptime engine.",
    no_args_is_help=True,
)
app.add_typer(db.app, name="db")
app.add_typer(monitor.app, name="monitor")
app.add_typer(incident.app, name="incident")
app.add_typer(audit.app, name="audit")
app.add_typer(alert.app, name="alert")
app.command("serve")(serve.serve_command)
app.command("worker")(worker.worker_command)

console = Console()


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
    with handle_errors(ctx):
        configure_cli_logging(verbose=verbose)


@app.command("version")
def version_command() -> None:
    """Print the version."""
    _print_version()
