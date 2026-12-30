"""``pulseops audit``: run log audits, watch live logs and inspect reports (ARCHITECTURE §11)."""

import asyncio
import uuid
from contextlib import nullcontext
from pathlib import Path
from typing import Annotated, BinaryIO, Final

import typer
from rich.text import Text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pulseops.cli.output import (
    print_audit_batch,
    print_audit_page,
    print_audit_report,
    print_json,
    print_json_line,
)
from pulseops.cli.runtime import err_console, handle_errors, run_async, session_factory_scope
from pulseops.core.clock import Clock, SystemClock
from pulseops.core.config import get_settings
from pulseops.domain.enums import LogFormat, Severity
from pulseops.schemas.audits import AuditReportRead, AuditReportSummary
from pulseops.schemas.common import Page
from pulseops.schemas.monitors import MonitorRead
from pulseops.services.alert_outbox import open_alert_outbox
from pulseops.services.audits import AuditService
from pulseops.services.log_watch import (
    DEFAULT_INTERVAL_SECONDS,
    LogWatcher,
    ReportCallback,
    Sleep,
    WatchTarget,
)
from pulseops.services.monitors import MonitorService
from pulseops.worker.runner import stop_on_signals

app = typer.Typer(
    name="audit", help="Run log audits and inspect their reports.", no_args_is_help=True
)

JsonOpt = Annotated[bool, typer.Option("--json", help="Print machine-readable JSON.")]
FormatOpt = Annotated[
    LogFormat, typer.Option("--format", help="Log format of the file.", show_default=False)
]
MonitorOpt = Annotated[
    str | None,
    typer.Option("--monitor", help="Attach the report to this monitor.", show_default=False),
]
MAX_WATCH_INTERVAL_SECONDS: Final = 3600

# How `audit watch` waits between polls. A module attribute so tests can swap in a fake
# (services take their sleep callable by injection, CLAUDE.md §4).
watch_sleep: Sleep = asyncio.sleep


async def _monitor(
    session_factory: async_sessionmaker[AsyncSession], clock: Clock, monitor: str | None
) -> MonitorRead | None:
    """The monitor called ``monitor``; ``NotFoundError`` (exit 3) if there is none."""
    if monitor is None:
        return None
    return await MonitorService(session_factory, clock).get_by_name(monitor)


async def _monitor_id(
    session_factory: async_sessionmaker[AsyncSession], clock: Clock, monitor: str | None
) -> uuid.UUID | None:
    """The id of the monitor called ``monitor``; ``NotFoundError`` (exit 3) if there is none."""
    found = await _monitor(session_factory, clock, monitor)
    return found.id if found is not None else None


async def _run_audit(
    source: BinaryIO, source_name: str, fmt: LogFormat, monitor: str | None
) -> AuditReportRead:
    """Resolve ``monitor`` by name, then audit ``source`` with the configured limits."""
    settings = get_settings()
    clock = SystemClock()
    async with session_factory_scope() as session_factory:
        monitor_id = await _monitor_id(session_factory, clock, monitor)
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
    fmt: FormatOpt,
    monitor: MonitorOpt = None,
    as_json: JsonOpt = False,
) -> None:
    """Audit a log file and print its findings. Exits 7 if too many lines fail to parse."""
    with handle_errors(ctx), path.open("rb") as source:
        report = run_async(_run_audit(source, str(path), fmt, monitor))
    if as_json:
        print_json(report)
    else:
        print_audit_report(report)


async def _watch(
    path: Path,
    fmt: LogFormat,
    monitor: str | None,
    *,
    interval: int,
    from_beginning: bool,
    on_report: ReportCallback,
) -> None:
    """Tail ``path`` and audit each batch of new lines until SIGINT or SIGTERM (§12.5).

    With ``PULSEOPS_ALERT_WEBHOOK_URL`` set, warning and critical batches are also alerted (§8.6),
    from this process: the outbox is shared with the worker, but no worker need be running.
    """
    settings = get_settings()
    clock = SystemClock()
    stop = asyncio.Event()
    with stop_on_signals(stop):
        async with (
            session_factory_scope() as session_factory,
            open_alert_outbox(settings, session_factory, clock) as outbox,
        ):
            found = await _monitor(session_factory, clock, monitor)
            target = (
                WatchTarget(path, fmt, found.id, found.name, found.url)
                if found is not None
                else WatchTarget(path, fmt)
            )
            watcher = LogWatcher(
                AuditService(session_factory, clock, settings),
                target,
                max_bytes=settings.audit_max_upload_bytes,
                sleep=watch_sleep,
                alerts=outbox,
            )
            await watcher.start(from_beginning=from_beginning)
            start = "the beginning" if from_beginning else "the end"
            err_console.print(
                Text(
                    f"Watching {path.name} ({fmt.value}) from {start}, every {interval} s. "
                    "Press Ctrl-C to stop."
                ),
                soft_wrap=True,
            )
            async with outbox.dispatching() if outbox is not None else nullcontext():
                await watcher.run(stop, interval=interval, on_report=on_report)


@app.command("watch")
def watch_command(
    ctx: typer.Context,
    path: Annotated[
        Path,
        typer.Argument(
            help="Log file to tail.",
            exists=True,
            dir_okay=False,
            readable=True,
            show_default=False,
        ),
    ],
    fmt: FormatOpt,
    interval: Annotated[
        int,
        typer.Option(
            "--interval",
            min=1,
            max=MAX_WATCH_INTERVAL_SECONDS,
            help="Seconds between polls for new lines.",
        ),
    ] = DEFAULT_INTERVAL_SECONDS,
    monitor: MonitorOpt = None,
    from_beginning: Annotated[
        bool,
        typer.Option(
            "--from-beginning", help="Audit the existing content first, not only new lines."
        ),
    ] = False,
    as_json: Annotated[
        bool, typer.Option("--json", help="Print each report as one JSON line.")
    ] = False,
) -> None:
    """Tail a log file and audit each batch of new complete lines until Ctrl-C.

    Each batch is saved as an audit report. A rejected batch is logged and watching goes on.
    Exits 0 on SIGINT/SIGTERM and 3 for an unknown monitor.
    """
    on_report = print_json_line if as_json else print_audit_batch
    with handle_errors(ctx):
        run_async(
            _watch(
                path,
                fmt,
                monitor,
                interval=interval,
                from_beginning=from_beginning,
                on_report=on_report,
            )
        )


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
