"""``pulseops worker``: run the scheduler until SIGINT/SIGTERM (ARCHITECTURE §3, §11)."""

import typer

from pulseops.cli.runtime import handle_errors, run_async
from pulseops.core.config import get_settings
from pulseops.worker.runner import run_worker


def worker_command(ctx: typer.Context) -> None:
    """Run the scheduler until SIGINT/SIGTERM; shutdown waits up to 10 s for running probes."""
    with handle_errors(ctx):
        run_async(run_worker(get_settings()))
