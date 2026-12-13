"""Rendering for CLI commands: Rich tables for people, Pydantic JSON for ``--json`` (§11)."""

from datetime import datetime

from pydantic import BaseModel
from rich.console import Console
from rich.table import Table
from rich.text import Text

from pulseops.schemas.common import Page
from pulseops.schemas.monitors import MonitorRead

console = Console()


def print_json(model: BaseModel) -> None:
    """Print ``model`` as indented JSON, unstyled and unwrapped, for machine consumption."""
    console.print(
        model.model_dump_json(indent=2), markup=False, highlight=False, emoji=False, soft_wrap=True
    )


def print_message(message: str) -> None:
    """Print a plain status line."""
    console.print(message, markup=False, highlight=False, emoji=False)


def _timestamp(moment: datetime | None) -> str:
    return moment.isoformat().replace("+00:00", "Z") if moment is not None else "-"


def print_monitor_page(page: Page[MonitorRead]) -> None:
    """Print a page of monitors as a table, followed by the paging position."""
    table = Table("Name", "URL", "Method", "Interval", "Enabled", "Status")
    for monitor in page.items:
        # `Text` cells: names and URLs are user input and must not be parsed as markup.
        table.add_row(
            Text(monitor.name),
            Text(monitor.url),
            Text(monitor.method.value),
            Text(f"{monitor.interval_seconds}s"),
            Text("yes" if monitor.enabled else "no"),
            Text(monitor.status.value),
        )
    console.print(table)
    shown = len(page.items)
    first = page.offset + 1 if shown else page.offset
    print_message(f"Showing {first}-{page.offset + shown} of {page.total} monitors.")


def print_monitor(monitor: MonitorRead) -> None:
    """Print one monitor's configuration and runtime state as a two-column table."""
    table = Table("Field", "Value", show_header=False)
    rows: list[tuple[str, str]] = [
        ("Name", monitor.name),
        ("ID", str(monitor.id)),
        ("URL", monitor.url),
        ("Method", monitor.method.value),
        ("Expected status", ", ".join(str(code) for code in monitor.expected_status_codes)),
        ("Keyword", monitor.keyword if monitor.keyword is not None else "-"),
        ("Interval", f"{monitor.interval_seconds}s"),
        ("Timeout", f"{monitor.timeout_seconds:g}s"),
        ("Follow redirects", "yes" if monitor.follow_redirects else "no"),
        ("Verify TLS", "yes" if monitor.verify_tls else "no"),
        ("Failure threshold", str(monitor.failure_threshold)),
        ("Recovery threshold", str(monitor.recovery_threshold)),
        ("Reopen cooldown", f"{monitor.reopen_cooldown_seconds}s"),
        ("Enabled", "yes" if monitor.enabled else "no"),
        ("Status", monitor.status.value),
        ("Consecutive failures", str(monitor.consecutive_failures)),
        ("Consecutive successes", str(monitor.consecutive_successes)),
        ("Last probe", _timestamp(monitor.last_probe_at)),
        ("Last status change", _timestamp(monitor.last_status_change_at)),
        ("Created", _timestamp(monitor.created_at)),
        ("Updated", _timestamp(monitor.updated_at)),
    ]
    for field, value in rows:
        table.add_row(Text(field), Text(value))
    console.print(table)
