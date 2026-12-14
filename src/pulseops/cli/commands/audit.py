"""``pulseops audit``: run log audits and inspect their reports, in-process (ARCHITECTURE §11)."""

import uuid
from pathlib import Path
from typing import Annotated, BinaryIO

import typer

from pulseops.cli.output import print_audit_page, print_audit_report, print_json
from pulseops.cli.runtime import handle_errors, run_async, session_factory_scope
from pulseops.core.clock import SystemClock
from pulseops.core.config import get_settings
from pulseops.domain.enums import LogFormat, Severity
from pulseops.schemas.audits import AuditReportRead, AuditReportSummary
from pulseops.schemas.common import Page
from pulseops.services.audits import AuditService
from pulseops.services.monitors import MonitorService

app = typer.Typer(
    name="audit", help="Run log audits and inspect their reports.", no_args_is_help=True
)

JsonOpt = Annotated[bool, typer.Option("--json", help="Print machine-readable JSON.")]


async def _run_audit(
    source: BinaryIO, source_name: str, fmt: LogFormat, monitor: str | None
) -> AuditReportRead:
    """Resolve ``monitor`` by name, then audit ``source`` with the configured limits."""
    settings = get_settings()
    clock = SystemClock()
    async with session_factory_scope() as session_factory:
        monitor_id = None
        if monitor is not None:
            monitor_id = (await MonitorService(session_factory, clock).get_by_name(monitor)).id
        return await AuditService(session_factory, clock, settings).run_audit(
            source,
            source_name,
            fmt,
            monitor_id=monitor_id,
            max_bytes=settings.audit_max_upload_bytes,
        )


@app.command("run")
def run_command(
    ctx: typer.Context,
    path: Annotated[
        Path,
        typer.Argument(
            help="Log file to audit.",
            exists=True,
            dir_okay=False,
            readable=True,
            show_default=False,
        ),
    ],
    fmt: Annotated[
        LogFormat, typer.Option("--format", help="Log format of the file.", show_default=False)
    ],
    monitor: Annotated[
        str | None,
        typer.Option("--monitor", help="Attach the report to this monitor.", show_default=False),
    ] = None,
    as_json: JsonOpt = False,
) -> None:
    """Audit a log file and print its findings. Exits 7 if too many lines fail to parse."""
    with handle_errors(ctx), path.open("rb") as source:
        report = run_async(_run_audit(source, str(path), fmt, monitor))
    if as_json:
        print_json(report)
    else:
        print_audit_report(report)


@app.command("list")
def list_command(
    ctx: typer.Context,
    min_severity: Annotated[
        Severity | None,
        typer.Option(
            "--min-severity",
            help="Only reports whose highest finding is at least this severe.",
            show_default=False,
        ),
    ] = None,
    as_json: JsonOpt = False,
) -> None:
    """List audit reports, newest first."""

    async def _list() -> Page[AuditReportSummary]:
        async with session_factory_scope() as session_factory:
            service = AuditService(session_factory, SystemClock(), get_settings())
            return await service.list(min_severity=min_severity)

    with handle_errors(ctx):
        page = run_async(_list())
    if as_json:
        print_json(page)
    else:
        print_audit_page(page)


@app.command("show")
def show_command(
    ctx: typer.Context,
    report_id: Annotated[uuid.UUID, typer.Argument(help="Audit report ID.", show_default=False)],
    as_json: JsonOpt = False,
) -> None:
    """Show one audit report with its findings."""

    async def _get() -> AuditReportRead:
        async with session_factory_scope() as session_factory:
            service = AuditService(session_factory, SystemClock(), get_settings())
            return await service.get(report_id)

    with handle_errors(ctx):
        report = run_async(_get())
    if as_json:
        print_json(report)
    else:
        print_audit_report(report)
