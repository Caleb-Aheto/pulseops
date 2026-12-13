"""``pulseops monitor``: manage monitors by name, in-process (ARCHITECTURE §11, ADR-1)."""

from collections.abc import Awaitable, Callable
from typing import Annotated

import typer

from pulseops.cli.output import (
    print_json,
    print_message,
    print_monitor_detail,
    print_monitor_page,
    print_probe_run,
)
from pulseops.cli.runtime import build_model, handle_errors, run_async, session_factory_scope
from pulseops.core.clock import SystemClock
from pulseops.core.config import get_settings
from pulseops.domain.enums import HttpMethod, MonitorStatus, ProbeOutcome, UptimeWindow
from pulseops.schemas.common import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, Page
from pulseops.schemas.monitors import MonitorCreate, MonitorDetail, MonitorRead, MonitorUpdate
from pulseops.schemas.probes import ProbeRunRead
from pulseops.services.monitors import MonitorService
from pulseops.services.probing import open_probe_service
from pulseops.services.uptime import UptimeService

app = typer.Typer(name="monitor", help="Manage uptime monitors.", no_args_is_help=True)

# `monitor check` completed, but the probe outcome was not `success` (§9.1, for scripting).
PROBE_NOT_SUCCESS_EXIT_CODE = 10

NameArg = Annotated[str, typer.Argument(help="Monitor name (slug).", show_default=False)]
JsonOpt = Annotated[bool, typer.Option("--json", help="Print machine-readable JSON.")]

# Plain assignments, not `type` statements: Typer reads the `Annotated` metadata at runtime
# and does not unwrap a `TypeAliasType`.
#
# Options shared by `add` and `update`. Each defaults to None so only the flags the user
# passed reach the schema, and the schema's own defaults stay the single source of truth.
MethodOpt = Annotated[
    HttpMethod | None, typer.Option("--method", help="HTTP method.", show_default=False)
]
ExpectOpt = Annotated[
    list[int] | None,
    typer.Option("--expect", help="Expected status code (repeatable).", show_default=False),
]
KeywordOpt = Annotated[
    str | None,
    typer.Option("--keyword", help="Text the response body must contain.", show_default=False),
]
IntervalOpt = Annotated[
    int | None, typer.Option("--interval", help="Seconds between probes.", show_default=False)
]
TimeoutOpt = Annotated[
    float | None, typer.Option("--timeout", help="Probe timeout in seconds.", show_default=False)
]
RedirectsOpt = Annotated[
    bool | None,
    typer.Option(
        "--follow-redirects/--no-follow-redirects", help="Follow redirects.", show_default=False
    ),
]
VerifyTlsOpt = Annotated[
    bool | None,
    typer.Option(
        "--verify-tls/--no-verify-tls", help="Verify TLS certificates.", show_default=False
    ),
]
FailureThresholdOpt = Annotated[
    int | None,
    typer.Option(
        "--failure-threshold", help="Failed probes that open an incident.", show_default=False
    ),
]
RecoveryThresholdOpt = Annotated[
    int | None,
    typer.Option(
        "--recovery-threshold", help="Successful probes that resolve it.", show_default=False
    ),
]
CooldownOpt = Annotated[
    int | None,
    typer.Option(
        "--reopen-cooldown", help="Seconds a resolved incident may reopen.", show_default=False
    ),
]
EnabledOpt = Annotated[
    bool | None,
    typer.Option("--enabled/--disabled", help="Schedule the monitor.", show_default=False),
]


def _service_call[T](call: Callable[[MonitorService], Awaitable[T]]) -> T:
    """Run ``call`` against a ``MonitorService`` on a fresh engine and return its result."""

    async def _run() -> T:
        async with session_factory_scope() as session_factory:
            return await call(MonitorService(session_factory, SystemClock()))

    return run_async(_run())


def _provided(**values: object) -> dict[str, object]:
    """Keep only the options the user actually passed."""
    return {field: value for field, value in values.items() if value is not None}


def _print(monitor: MonitorRead, message: str, *, as_json: bool) -> None:
    if as_json:
        print_json(monitor)
    else:
        print_message(message)


@app.command("add")
def add_command(
    ctx: typer.Context,
    name: NameArg,
    url: Annotated[str, typer.Argument(help="http(s) URL to probe.", show_default=False)],
    method: MethodOpt = None,
    expect: ExpectOpt = None,
    keyword: KeywordOpt = None,
    interval: IntervalOpt = None,
    timeout: TimeoutOpt = None,
    follow_redirects: RedirectsOpt = None,
    verify_tls: VerifyTlsOpt = None,
    failure_threshold: FailureThresholdOpt = None,
    recovery_threshold: RecoveryThresholdOpt = None,
    reopen_cooldown: CooldownOpt = None,
    enabled: EnabledOpt = None,
    as_json: JsonOpt = False,
) -> None:
    """Create a monitor."""
    with handle_errors(ctx):
        data = build_model(
            MonitorCreate,
            {"name": name, "url": url}
            | _provided(
                method=method,
                expected_status_codes=expect or None,
                keyword=keyword,
                interval_seconds=interval,
                timeout_seconds=timeout,
                follow_redirects=follow_redirects,
                verify_tls=verify_tls,
                failure_threshold=failure_threshold,
                recovery_threshold=recovery_threshold,
                reopen_cooldown_seconds=reopen_cooldown,
                enabled=enabled,
            ),
        )
        monitor = _service_call(lambda service: service.create(data))
    _print(monitor, f"Created monitor '{monitor.name}' ({monitor.id}).", as_json=as_json)


@app.command("list")
def list_command(
    ctx: typer.Context,
    enabled: Annotated[
        bool | None,
        typer.Option(
            "--enabled/--disabled", help="Only enabled or only paused.", show_default=False
        ),
    ] = None,
    status: Annotated[
        MonitorStatus | None,
        typer.Option("--status", help="Only monitors in this state.", show_default=False),
    ] = None,
    limit: Annotated[
        int, typer.Option("--limit", min=1, max=MAX_PAGE_LIMIT, help="Page size.")
    ] = DEFAULT_PAGE_LIMIT,
    offset: Annotated[int, typer.Option("--offset", min=0, help="Monitors to skip.")] = 0,
    as_json: JsonOpt = False,
) -> None:
    """List monitors by name."""
    with handle_errors(ctx):
        page: Page[MonitorRead] = _service_call(
            lambda service: service.list(enabled=enabled, status=status, limit=limit, offset=offset)
        )
    if as_json:
        print_json(page)
    else:
        print_monitor_page(page)


async def _detail(name: str) -> MonitorDetail:
    """The monitor called ``name`` with its latest probe runs and 24 h telemetry."""
    clock = SystemClock()
    async with session_factory_scope() as session_factory:
        monitor = await MonitorService(session_factory, clock).get_by_name(name)
        uptime_service = UptimeService(session_factory, clock)
        runs = await uptime_service.latest_runs(monitor.id)
        uptime = await uptime_service.summarize(monitor.id, UptimeWindow.ONE_DAY)
    return MonitorDetail(**monitor.model_dump(), latest_probe_runs=runs, uptime=uptime)


@app.command("show")
def show_command(ctx: typer.Context, name: NameArg, as_json: JsonOpt = False) -> None:
    """Show a monitor's configuration, state, latest 10 probe runs and 24 h uptime."""
    with handle_errors(ctx):
        detail = run_async(_detail(name))
    if as_json:
        print_json(detail)
    else:
        print_monitor_detail(detail)


@app.command("update")
def update_command(
    ctx: typer.Context,
    name: NameArg,
    rename: Annotated[
        str | None, typer.Option("--rename", help="New monitor name.", show_default=False)
    ] = None,
    url: Annotated[
        str | None, typer.Option("--url", help="New http(s) URL.", show_default=False)
    ] = None,
    method: MethodOpt = None,
    expect: ExpectOpt = None,
    keyword: KeywordOpt = None,
    clear_keyword: Annotated[
        bool, typer.Option("--clear-keyword", help="Remove the keyword assertion.")
    ] = False,
    interval: IntervalOpt = None,
    timeout: TimeoutOpt = None,
    follow_redirects: RedirectsOpt = None,
    verify_tls: VerifyTlsOpt = None,
    failure_threshold: FailureThresholdOpt = None,
    recovery_threshold: RecoveryThresholdOpt = None,
    reopen_cooldown: CooldownOpt = None,
    enabled: EnabledOpt = None,
    as_json: JsonOpt = False,
) -> None:
    """Change some of a monitor's settings; unspecified settings keep their value."""
    with handle_errors(ctx):
        values = _provided(
            name=rename,
            url=url,
            method=method,
            expected_status_codes=expect or None,
            keyword=keyword,
            interval_seconds=interval,
            timeout_seconds=timeout,
            follow_redirects=follow_redirects,
            verify_tls=verify_tls,
            failure_threshold=failure_threshold,
            recovery_threshold=recovery_threshold,
            reopen_cooldown_seconds=reopen_cooldown,
            enabled=enabled,
        )
        if clear_keyword:
            if keyword is not None:
                raise typer.BadParameter(
                    "cannot be combined with --keyword", param_hint="'--clear-keyword'"
                )
            values["keyword"] = None
        data = build_model(MonitorUpdate, values)

        async def _update(service: MonitorService) -> MonitorRead:
            current = await service.get_by_name(name)
            return await service.update(current.id, data)

        monitor = _service_call(_update)
    _print(monitor, f"Updated monitor '{monitor.name}'.", as_json=as_json)


@app.command("pause")
def pause_command(ctx: typer.Context, name: NameArg, as_json: JsonOpt = False) -> None:
    """Stop scheduling a monitor's probes (idempotent)."""
    with handle_errors(ctx):

        async def _pause(service: MonitorService) -> MonitorRead:
            return await service.pause((await service.get_by_name(name)).id)

        monitor = _service_call(_pause)
    _print(monitor, f"Monitor '{monitor.name}' is paused.", as_json=as_json)


@app.command("resume")
def resume_command(ctx: typer.Context, name: NameArg, as_json: JsonOpt = False) -> None:
    """Resume scheduling a monitor's probes (idempotent)."""
    with handle_errors(ctx):

        async def _resume(service: MonitorService) -> MonitorRead:
            return await service.resume((await service.get_by_name(name)).id)

        monitor = _service_call(_resume)
    _print(monitor, f"Monitor '{monitor.name}' is enabled.", as_json=as_json)


@app.command("remove")
def remove_command(
    ctx: typer.Context,
    name: NameArg,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Do not ask for confirmation.")] = False,
) -> None:
    """Delete a monitor with its probe history and incidents."""
    with handle_errors(ctx):
        monitor = _service_call(lambda service: service.get_by_name(name))
        if not yes:
            typer.confirm(
                f"Delete monitor '{monitor.name}' with its probe history and incidents?",
                abort=True,
            )
        _service_call(lambda service: service.delete(monitor.id))
    print_message(f"Removed monitor '{monitor.name}'.")


async def _check(name: str, *, force: bool) -> ProbeRunRead:
    """Run a manual probe of the monitor called ``name``."""
    clock = SystemClock()
    async with (
        session_factory_scope() as session_factory,
        open_probe_service(session_factory, get_settings(), clock) as probe_service,
    ):
        monitor = await MonitorService(session_factory, clock).get_by_name(name)
        return await probe_service.run_manual(monitor.id, force=force)


@app.command("check")
def check_command(
    ctx: typer.Context,
    name: NameArg,
    force: Annotated[
        bool, typer.Option("--force", help="Ignore the manual probe cooldown.")
    ] = False,
    as_json: JsonOpt = False,
) -> None:
    """Probe a monitor now. Exits 10 if the outcome is not success."""
    with handle_errors(ctx):
        run = run_async(_check(name, force=force))
    if as_json:
        print_json(run)
    else:
        print_probe_run(name, run)
    if run.outcome is not ProbeOutcome.SUCCESS:
        raise typer.Exit(code=PROBE_NOT_SUCCESS_EXIT_CODE)
