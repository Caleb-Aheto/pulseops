"""``pulseops serve``: run the HTTP API under uvicorn (ARCHITECTURE §3, §11, §15).

Two refusals guard the deployment:

* a non-loopback ``--host`` without ``PULSEOPS_API_TOKEN`` (unless ``--insecure-no-auth``);
* the embedded worker with ``--workers > 1``, which would run one scheduler per process.
"""

import ipaddress
from typing import Annotated, Final

import typer
import uvicorn
from rich.console import Console

from pulseops.api.app import create_app
from pulseops.cli.runtime import handle_errors
from pulseops.core.config import Settings, get_settings
from pulseops.core.errors import ConfigurationError

# Import string of the factory each uvicorn worker process calls when `--workers > 1`.
APP_FACTORY: Final = "pulseops.api.app:create_app_from_env"

err_console = Console(stderr=True)


def is_loopback(host: str) -> bool:
    """Whether ``host`` is ``localhost`` or a loopback IP literal; other names count as public."""
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.removeprefix("[").removesuffix("]")).is_loopback
    except ValueError:
        return False


def check_bind(settings: Settings, host: str, *, insecure_no_auth: bool) -> bool:
    """Refuse a non-loopback bind without a token (§15); return whether auth is knowingly off."""
    if settings.api_token is not None or is_loopback(host):
        return False
    if not insecure_no_auth:
        raise ConfigurationError(
            f"Refusing to bind {host!r} without PULSEOPS_API_TOKEN: the API would be open to "
            "the network. Set PULSEOPS_API_TOKEN, bind a loopback address (127.0.0.1), or pass "
            "--insecure-no-auth."
        )
    return True


def check_workers(*, embedded_worker: bool, workers: int) -> None:
    """Refuse the embedded worker with more than one API process (§3)."""
    if embedded_worker and workers > 1:
        raise ConfigurationError(
            "The embedded worker needs a single API process: drop --workers or "
            "--embedded-worker (PULSEOPS_EMBEDDED_WORKER), and run `pulseops worker` instead."
        )


def serve_command(
    ctx: typer.Context,
    host: Annotated[
        str | None,
        typer.Option("--host", help="Bind address. [default: PULSEOPS_API_HOST or 127.0.0.1]"),
    ] = None,
    port: Annotated[
        int | None,
        typer.Option(
            "--port", min=1, max=65535, help="Bind port. [default: PULSEOPS_API_PORT or 8000]"
        ),
    ] = None,
    workers: Annotated[
        int, typer.Option("--workers", min=1, help="Number of API worker processes.")
    ] = 1,
    embedded_worker: Annotated[
        bool,
        typer.Option(
            "--embedded-worker",
            help="Run the scheduler inside the API process (single process only).",
        ),
    ] = False,
    insecure_no_auth: Annotated[
        bool,
        typer.Option(
            "--insecure-no-auth",
            help="Allow a non-loopback --host without PULSEOPS_API_TOKEN.",
        ),
    ] = False,
) -> None:
    """Run the HTTP API (uvicorn)."""
    with handle_errors(ctx):
        settings = get_settings()
        bind_host = host if host is not None else settings.api_host
        bind_port = port if port is not None else settings.api_port
        embedded = embedded_worker or settings.embedded_worker
        check_workers(embedded_worker=embedded, workers=workers)
        if check_bind(settings, bind_host, insecure_no_auth=insecure_no_auth):
            err_console.print(
                f"Warning: serving on {bind_host} without authentication (--insecure-no-auth).",
                style="yellow",
                highlight=False,
                markup=False,
            )
        # `log_config=None`: uvicorn's records go through the handler `configure_logging` set.
        if workers > 1:
            uvicorn.run(
                APP_FACTORY,
                factory=True,
                host=bind_host,
                port=bind_port,
                workers=workers,
                log_config=None,
            )
            return
        app = create_app(settings.model_copy(update={"embedded_worker": embedded}))
        uvicorn.run(app, host=bind_host, port=bind_port, log_config=None)
