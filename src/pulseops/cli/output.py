"""Rendering for CLI commands: Rich tables for people, Pydantic JSON for ``--json`` (§11)."""

from datetime import datetime

from pydantic import BaseModel
from rich.console import Console
from rich.table import Table
from rich.text import Text

from pulseops.domain.enums import AlertDeliveryStatus, AuditStatus, Severity
from pulseops.schemas.alerts import AlertDeliveryRead
from pulseops.schemas.audits import AuditReportRead, AuditReportSummary, FindingRead
from pulseops.schemas.common import Page
from pulseops.schemas.incidents import IncidentRead
from pulseops.schemas.monitors import MonitorDetail, MonitorRead
from pulseops.schemas.probes import ProbeRunRead, UptimeRead

console = Console()


def print_json(model: BaseModel) -> None:
    """Print ``model`` as indented JSON, unstyled and unwrapped, for machine consumption."""
    console.print(
        model.model_dump_json(indent=2), markup=False, highlight=False, emoji=False, soft_wrap=True
    )


def print_json_line(model: BaseModel) -> None:
    """Print ``model`` as one compact JSON line, so a stream of them is JSON Lines."""
    console.print(
        model.model_dump_json(), markup=False, highlight=False, emoji=False, soft_wrap=True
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
        ("TLS expires", _timestamp(monitor.tls_expires_at)),
        ("TLS alert level", monitor.tls_alert_level.value),
        ("Created", _timestamp(monitor.created_at)),
        ("Updated", _timestamp(monitor.updated_at)),
    ]
    for field, value in rows:
        table.add_row(Text(field), Text(value))
    console.print(table)


def _seconds(moment: datetime) -> str:
    return moment.isoformat(timespec="seconds").replace("+00:00", "Z")


def print_monitor_detail(detail: MonitorDetail) -> None:
    """Print a monitor, then its "Latest 10 probe runs" and "24 h uptime" panels (§11)."""
    print_monitor(detail)
    print_probe_runs(detail.latest_probe_runs)
    print_uptime(detail.uptime, title="24 h uptime")


def print_probe_runs(runs: list[ProbeRunRead]) -> None:
    """Print recent probe runs, newest first, as a titled table."""
    if not runs:
        print_message("Latest 10 probe runs: none yet.")
        return
    # Fits 79 columns (Rich on Windows) for the widest row: "60000 ms", "301 too_many_redirects".
    # Narrower terminals fold the result rather than truncate it.
    table = Table(
        "Started (UTC)",
        "Trigger",
        "Outcome",
        "Latency",
        "Result",
        title="Latest 10 probe runs",
        pad_edge=False,
    )
    table.columns[0].no_wrap = True
    table.columns[4].overflow = "fold"
    for run in runs:
        table.add_row(
            Text(run.started_at.strftime("%Y-%m-%d %H:%M:%S")),
            Text(run.trigger.value),
            Text(run.outcome.value),
            Text(f"{run.duration_ms} ms"),
            Text(_result(run)),
        )
    console.print(table)


def _result(run: ProbeRunRead) -> str:
    """``"<status> <error_type>"``, either part omitted when absent; ``"-"`` when both are."""
    parts = [str(run.status_code) if run.status_code is not None else "", run.error_type or ""]
    return " ".join(part for part in parts if part) or "-"


def print_uptime(uptime: UptimeRead, *, title: str) -> None:
    """Print a telemetry summary as a titled two-column table (§8.5)."""
    table = Table("Field", "Value", show_header=False, title=title)
    latency = uptime.latency_ms
    rows: list[tuple[str, str]] = [
        ("Window", f"{_seconds(uptime.start)} to {_seconds(uptime.end)}"),
        ("Uptime", f"{uptime.uptime_pct:.3f} %" if uptime.uptime_pct is not None else "-"),
        ("Scheduled probes", f"{uptime.successful_probes} successful of {uptime.total_probes}"),
        (
            "Latency p50 / p95 / p99",
            f"{latency.p50} / {latency.p95} / {latency.p99} ms" if latency is not None else "-",
        ),
        ("Incidents", str(uptime.incident_count)),
        ("Downtime", f"{uptime.downtime_seconds:g}s"),
    ]
    for field, value in rows:
        table.add_row(Text(field), Text(value))
    console.print(table)


def print_probe_run(name: str, run: ProbeRunRead) -> None:
    """Print a one-line summary of a probe run of the monitor called ``name``."""
    detail = f"HTTP {run.status_code}" if run.status_code is not None else "no response"
    if run.error_type is not None:
        detail = f"{detail}, {run.error_type}"
    attempts = "attempt" if run.attempts == 1 else "attempts"
    print_message(
        f"Probe of '{name}': {run.outcome.value} ({detail}) in {run.duration_ms} ms, "
        f"{run.attempts} {attempts}."
    )
    if run.error_message is not None:
        print_message(run.error_message)


def print_incident_page(page: Page[IncidentRead]) -> None:
    """Print a page of incidents as a table, followed by the paging position.

    The full ID stays on one line, since ``incident show`` / ``ack`` take it; details such as
    resolution and acknowledgement are in ``incident show``.
    """
    table = Table("ID", "Status", "Opened", "Title")
    table.columns[0].no_wrap = True
    table.columns[2].no_wrap = True
    for incident in page.items:
        # `Text` cells: titles embed monitor names and must not be parsed as markup.
        table.add_row(
            Text(str(incident.id)),
            Text(incident.status.value),
            Text(_timestamp(incident.opened_at)),
            Text(incident.title),
        )
    console.print(table)
    shown = len(page.items)
    first = page.offset + 1 if shown else page.offset
    print_message(f"Showing {first}-{page.offset + shown} of {page.total} incidents.")


def print_incident(incident: IncidentRead) -> None:
    """Print one incident as a two-column table."""
    table = Table("Field", "Value", show_header=False)
    rows: list[tuple[str, str]] = [
        ("ID", str(incident.id)),
        ("Monitor ID", str(incident.monitor_id)),
        ("Status", incident.status.value),
        ("Title", incident.title),
        ("Opened", _timestamp(incident.opened_at)),
        ("Resolved", _timestamp(incident.resolved_at)),
        ("Acknowledged", _timestamp(incident.acknowledged_at)),
        ("Reopen count", str(incident.reopen_count)),
        ("Failed probes", str(incident.failed_probe_count)),
        ("Last error", incident.last_error if incident.last_error is not None else "-"),
    ]
    for field, value in rows:
        table.add_row(Text(field), Text(value))
    console.print(table)


# Rich styles for the audit enums (§12.4). Only these cells are coloured; text stays plain.
_SEVERITY_STYLES: dict[Severity, str] = {
    Severity.NONE: "dim",
    Severity.INFO: "cyan",
    Severity.WARNING: "yellow",
    Severity.CRITICAL: "bold red",
}
_AUDIT_STATUS_STYLES: dict[AuditStatus, str] = {
    AuditStatus.RUNNING: "yellow",
    AuditStatus.COMPLETED: "green",
    AuditStatus.FAILED: "red",
}


def _severity(severity: Severity) -> Text:
    return Text(severity.value, style=_SEVERITY_STYLES[severity])


def _lines(report: AuditReportSummary) -> str:
    return f"{report.lines_parsed} parsed, {report.lines_rejected} rejected of {report.lines_total}"


def print_audit_page(page: Page[AuditReportSummary]) -> None:
    """Print a page of audit reports as a table, followed by the paging position.

    The full ID stays on one line, since ``audit show`` takes it.
    """
    table = Table("ID", "Created", "Source", "Format", "Status", "Severity")
    for column in (0, 1, 3, 4, 5):
        table.columns[column].no_wrap = True
    table.columns[2].overflow = "fold"
    for report in page.items:
        # `Text` cells: source names are user input and must not be parsed as markup.
        table.add_row(
            Text(str(report.id)),
            Text(_seconds(report.created_at)),
            Text(report.source_name),
            Text(report.log_format.value),
            Text(report.status.value, style=_AUDIT_STATUS_STYLES[report.status]),
            _severity(report.max_severity),
        )
    console.print(table)
    shown = len(page.items)
    first = page.offset + 1 if shown else page.offset
    print_message(f"Showing {first}-{page.offset + shown} of {page.total} audit reports.")


def print_audit_report(report: AuditReportRead) -> None:
    """Print a report's facts as a two-column table, then its findings coloured by severity."""
    table = Table("Field", "Value", show_header=False)
    rows: list[tuple[str, Text]] = [
        ("ID", Text(str(report.id))),
        ("Source", Text(report.source_name)),
        ("Format", Text(report.log_format.value)),
        ("Status", Text(report.status.value, style=_AUDIT_STATUS_STYLES[report.status])),
        ("Monitor ID", Text(str(report.monitor_id) if report.monitor_id is not None else "-")),
        ("Lines", Text(_lines(report))),
        ("Size", Text(f"{report.source_bytes} bytes")),
        ("SHA-256", Text(report.source_sha256 or "-")),
        ("Window", Text(f"{_timestamp(report.window_start)} to {_timestamp(report.window_end)}")),
        ("Max severity", _severity(report.max_severity)),
        ("Created", Text(_timestamp(report.created_at))),
        ("Completed", Text(_timestamp(report.completed_at))),
    ]
    if report.error_message is not None:
        rows.append(("Error", Text(report.error_message)))
    for field, value in rows:
        table.add_row(Text(field), value)
    console.print(table)
    print_findings(report.findings)


def print_findings(findings: list[FindingRead]) -> None:
    """Print audit findings in rule-ID order, with each severity cell coloured."""
    if not findings:
        print_message("Findings: none.")
        return
    table = Table("Rule", "Severity", "Title", "Detail", title="Findings")
    table.columns[0].no_wrap = True
    table.columns[1].no_wrap = True
    for finding in findings:
        table.add_row(
            Text(finding.rule_id),
            _severity(finding.severity),
            Text(finding.title),
            Text(finding.detail),
        )
    console.print(table)


def print_audit_batch(report: AuditReportRead) -> None:
    """Print one line for a report that ``audit watch`` completed, coloured by severity."""
    line = Text.assemble(
        f"{_seconds(report.created_at)}  {report.id}  {_lines(report)}  "
        f"findings {len(report.findings)}  max severity ",
        _severity(report.max_severity),
    )
    console.print(line, soft_wrap=True)


_DELIVERY_STATUS_STYLES: dict[AlertDeliveryStatus, str] = {
    AlertDeliveryStatus.DELIVERED: "green",
    AlertDeliveryStatus.FAILED: "red",
}


def _delivery_status(delivery: AlertDeliveryRead) -> Text:
    return Text(delivery.status.value, style=_DELIVERY_STATUS_STYLES[delivery.status])


def print_alert_deliveries(page: Page[AlertDeliveryRead]) -> None:
    """Print a page of webhook deliveries as a table, followed by the paging position."""
    # Seven columns on a narrow terminal: text columns fold, numbers never wrap, and the
    # detail takes whatever width is left.
    table = Table()
    table.add_column("Time", min_width=10)
    table.add_column("Event", overflow="fold")
    table.add_column("Monitor", overflow="fold")
    table.add_column("Status", overflow="fold")
    table.add_column("Attempts", justify="right", no_wrap=True)
    table.add_column("HTTP", justify="right", no_wrap=True)
    table.add_column("Detail", ratio=1, overflow="fold")
    for delivery in page.items:
        # `Text` cells: titles and monitor names are user data and must not be parsed as markup.
        table.add_row(
            # A space, not ISO's "T", so a narrow terminal wraps the time under the date.
            Text(delivery.created_at.strftime("%Y-%m-%d %H:%M:%SZ")),
            Text(delivery.event_type.value),
            Text(delivery.monitor_name or "-"),
            _delivery_status(delivery),
            Text(str(delivery.attempts)),
            Text(str(delivery.http_status) if delivery.http_status is not None else "-"),
            Text(delivery.error_summary or delivery.title),
        )
    console.print(table)
    shown = len(page.items)
    first = page.offset + 1 if shown else page.offset
    print_message(f"Showing {first}-{page.offset + shown} of {page.total} deliveries.")


def print_alert_delivery(delivery: AlertDeliveryRead) -> None:
    """Print one webhook delivery as a two-column table."""
    table = Table("Field", "Value", show_header=False)
    rows: list[tuple[str, Text]] = [
        ("ID", Text(str(delivery.id))),
        ("Event", Text(delivery.event_type.value)),
        ("Severity", Text(delivery.severity.value)),
        ("Title", Text(delivery.title)),
        ("Monitor", Text(delivery.monitor_name or "-")),
        ("Status", _delivery_status(delivery)),
        ("Attempts", Text(str(delivery.attempts))),
        ("HTTP status", Text(str(delivery.http_status) if delivery.http_status else "-")),
        ("Error", Text(delivery.error_summary or "-")),
        ("Created", Text(_timestamp(delivery.created_at))),
        ("Completed", Text(_timestamp(delivery.completed_at))),
    ]
    for field, value in rows:
        table.add_row(Text(field), value)
    console.print(table)
