"""``pulseops incident``: list, show and acknowledge incidents, in-process (ARCHITECTURE §11)."""

import uuid
from collections.abc import Awaitable, Callable
from typing import Annotated

import typer

from pulseops.cli.output import print_incident, print_incident_page, print_json, print_message
from pulseops.cli.runtime import handle_errors, run_async, session_factory_scope
from pulseops.core.clock import SystemClock
from pulseops.domain.enums import IncidentStatus
from pulseops.schemas.common import Page
from pulseops.schemas.incidents import IncidentRead
from pulseops.services.incidents import IncidentService
from pulseops.services.monitors import MonitorService

app = typer.Typer(name="incident", help="Inspect and acknowledge incidents.", no_args_is_help=True)

IdArg = Annotated[uuid.UUID, typer.Argument(help="Incident ID.", show_default=False)]
JsonOpt = Annotated[bool, typer.Option("--json", help="Print machine-readable JSON.")]


def _service_call[T](call: Callable[[IncidentService, MonitorService], Awaitable[T]]) -> T:
    """Run ``call`` against incident and monitor services on a fresh engine."""

    async def _run() -> T:
        clock = SystemClock()
        async with session_factory_scope() as session_factory:
            return await call(
                IncidentService(session_factory, clock), MonitorService(session_factory, clock)
            )

    return run_async(_run())


@app.command("list")
def list_command(
    ctx: typer.Context,
    open_only: Annotated[bool, typer.Option("--open", help="Only open incidents.")] = False,
    monitor: Annotated[
        str | None,
        typer.Option("--monitor", help="Only incidents of this monitor.", show_default=False),
    ] = None,
    as_json: JsonOpt = False,
) -> None:
    """List incidents, open first, then newest first."""
    status = IncidentStatus.OPEN if open_only else None

    async def _list(incidents: IncidentService, monitors: MonitorService) -> Page[IncidentRead]:
        monitor_id = (await monitors.get_by_name(monitor)).id if monitor is not None else None
        return await incidents.list(status=status, monitor_id=monitor_id)

    with handle_errors(ctx):
        page = _service_call(_list)
    if as_json:
        print_json(page)
    else:
        print_incident_page(page)


@app.command("show")
def show_command(ctx: typer.Context, incident_id: IdArg, as_json: JsonOpt = False) -> None:
    """Show one incident."""
    with handle_errors(ctx):
        incident = _service_call(lambda incidents, _: incidents.get(incident_id))
    if as_json:
        print_json(incident)
    else:
        print_incident(incident)


@app.command("ack")
def ack_command(ctx: typer.Context, incident_id: IdArg, as_json: JsonOpt = False) -> None:
    """Acknowledge an open incident (idempotent)."""
    with handle_errors(ctx):
        incident = _service_call(lambda incidents, _: incidents.acknowledge(incident_id))
    if as_json:
        print_json(incident)
    else:
        print_message(f"Incident {incident.id} is acknowledged.")
