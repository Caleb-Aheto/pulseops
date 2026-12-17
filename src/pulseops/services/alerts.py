"""Outbound webhook alerts: incidents, live-audit findings, TLS expiry (ARCHITECTURE §8.6).

Callers build an :class:`Alert` with the pure builders here, **after** their transaction has
committed, and hand it to an :class:`AlertNotifier`. The webhook notifier posts it from a
background task, so a slow or failing webhook can never delay or roll back a probe, incident
or audit transaction. Delivery is best effort: no retries and no delivery log. Network
errors, timeouts and non-2xx answers are logged as ``alert.failed`` and dropped.

The payload is one JSON object. Its ``content`` (Discord) and ``text`` (Slack) fields carry a
ready-to-read message, so a chat incoming webhook renders it without any adapter.
"""

import asyncio
import logging
import math
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final, Protocol
from urllib.parse import urlsplit

import httpx

from pulseops import __version__
from pulseops.core.config import Settings
from pulseops.core.logging import log_event
from pulseops.domain.enums import AlertEvent, AuditStatus, Severity, TlsAlertLevel
from pulseops.domain.incident_policy import Action
from pulseops.schemas.audits import AuditReportRead
from pulseops.schemas.incidents import IncidentRead

logger = logging.getLogger(__name__)

# Hard deadline for one delivery: connect, send and the response status line.
ALERT_TIMEOUT_SECONDS: Final = 5.0
# Deliveries in flight at once; beyond this, new alerts are dropped (``alert.dropped``).
MAX_PENDING_ALERTS: Final = 100
# How long closing the notifier waits for deliveries in flight before cancelling them.
ALERT_SHUTDOWN_GRACE_SECONDS: Final = 2.0
# Discord rejects a ``content`` longer than this; Slack accepts far more.
CHAT_TEXT_LIMIT: Final = 2000
USER_AGENT: Final = f"pulseops/{__version__} (+alert-webhook)"

# The incident actions that alert (§8.6). EXTEND and NONE never do.
ALERTING_ACTIONS: Final[dict[Action, AlertEvent]] = {
    Action.OPEN: AlertEvent.INCIDENT_OPENED,
    Action.REOPEN: AlertEvent.INCIDENT_REOPENED,
    Action.RESOLVE: AlertEvent.INCIDENT_RESOLVED,
}
# A completed live-audit report alerts when its ``max_severity`` is one of these.
ALERTING_SEVERITIES: Final = frozenset({Severity.WARNING, Severity.CRITICAL})
# The severity of a ``tls.expiry`` alert for each level that alerts (§7.3); ``none`` never does.
TLS_SEVERITIES: Final[dict[TlsAlertLevel, Severity]] = {
    TlsAlertLevel.WARNING: Severity.WARNING,
    TlsAlertLevel.CRITICAL: Severity.CRITICAL,
    TlsAlertLevel.EXPIRED: Severity.CRITICAL,
}

type JsonObject = dict[str, object]


@dataclass(frozen=True, slots=True)
class AlertMonitor:
    """The monitor an alert is about, as shown in the payload."""

    id: uuid.UUID
    name: str
    url: str


@dataclass(frozen=True, slots=True)
class AlertTls:
    """The TLS certificate state a ``tls.expiry`` alert reports (§7.3)."""

    alert_level: TlsAlertLevel
    expires_at: datetime | None  # None: verification refused it as expired, date unknown
    days_left: int | None  # whole days until expiry, rounded down; negative once expired


@dataclass(frozen=True, slots=True)
class Alert:
    """One alert: what happened, how bad it is, and the records it concerns."""

    event: AlertEvent
    title: str
    severity: Severity
    summary: str
    occurred_at: datetime
    monitor: AlertMonitor | None = None
    incident: IncidentRead | None = None
    audit_report: AuditReportRead | None = None
    tls: AlertTls | None = None


# --- pure alert builders -------------------------------------------------------------


def _iso_z(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def format_duration(duration: timedelta) -> str:
    """``timedelta`` as ``"1d 2h"``, ``"3h 4m"``, ``"5m 6s"`` or ``"7s"`` (two units at most)."""
    seconds = max(0, round(duration.total_seconds()))
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    units = [(days, "d"), (hours, "h"), (minutes, "m"), (seconds, "s")]
    first = next((index for index, (value, _) in enumerate(units) if value), len(units) - 1)
    return " ".join(f"{value}{unit}" for value, unit in units[first : first + 2] if value) or "0s"


def incident_alert(
    action: Action, monitor: AlertMonitor, incident: IncidentRead, now: datetime
) -> Alert | None:
    """The alert for an applied incident decision; ``None`` for EXTEND and NONE (§8.6)."""
    event = ALERTING_ACTIONS.get(action)
    if event is None:
        return None
    last_error = f" Last error: {incident.last_error}." if incident.last_error else ""
    match event:
        case AlertEvent.INCIDENT_OPENED:
            title = incident.title
            severity = Severity.CRITICAL
            summary = (
                f"{monitor.name} failed {incident.failed_probe_count} consecutive scheduled "
                f"probe(s).{last_error}"
            )
        case AlertEvent.INCIDENT_REOPENED:
            title = f"{incident.title} (reopened)"
            severity = Severity.CRITICAL
            summary = (
                f"{monitor.name} failed again within its reopen cooldown, so the last incident "
                f"was reopened (reopen #{incident.reopen_count}).{last_error}"
            )
        case _:
            resolved_at = incident.resolved_at or now
            title = f"{monitor.name} has recovered"
            severity = Severity.INFO
            summary = (
                f"{monitor.name} is up again after "
                f"{format_duration(resolved_at - incident.opened_at)} of downtime "
                f"({incident.failed_probe_count} failed probe(s))."
            )
    return Alert(event, title, severity, summary, now, monitor=monitor, incident=incident)


def audit_alert(report: AuditReportRead, monitor: AlertMonitor | None) -> Alert | None:
    """The alert for a live-audit report; ``None`` unless completed with warning or worse."""
    if report.status is not AuditStatus.COMPLETED or report.max_severity not in ALERTING_SEVERITIES:
        return None
    listed = ", ".join(
        f"{finding.rule_id} {finding.title} ({finding.severity.value})"
        for finding in report.findings
    )
    summary = (
        f"{len(report.findings)} finding(s) in {report.lines_total} line(s) of "
        f"{report.source_name}: {listed}."
    )
    return Alert(
        AlertEvent.AUDIT_FINDINGS,
        f"Log audit of {report.source_name}: {report.max_severity.value} findings",
        report.max_severity,
        summary,
        report.completed_at or report.created_at,
        monitor=monitor,
        audit_report=report,
    )


def days_left(expires_at: datetime, now: datetime) -> int:
    """Whole days from ``now`` until ``expires_at``, rounded down (negative once expired)."""
    return math.floor((expires_at - now) / timedelta(days=1))


def _in_days(days: int) -> str:
    if days <= 0:
        return "in less than a day"
    return "in 1 day" if days == 1 else f"in {days} days"


def tls_alert(
    monitor: AlertMonitor, level: TlsAlertLevel, expires_at: datetime | None, now: datetime
) -> Alert | None:
    """The ``tls.expiry`` alert for a monitor whose certificate reached ``level`` (§7.3).

    ``None`` for ``none``, and for ``warning`` or ``critical`` without a date (impossible from
    the policy). The caller sends it only when the level got worse.
    """
    severity = TLS_SEVERITIES.get(level)
    if severity is None:
        return None
    host = urlsplit(monitor.url).hostname or monitor.url
    expired = level is TlsAlertLevel.EXPIRED
    if expires_at is None:
        if not expired:
            return None
        left = None
        title = f"{monitor.name}: TLS certificate has expired"
        summary = f"The TLS certificate of {host} has expired: verification rejects it."
    else:
        left = days_left(expires_at, now)
        when = _iso_z(expires_at)
        if expired:
            title = f"{monitor.name}: TLS certificate has expired"
            summary = f"The TLS certificate of {host} expired at {when}."
        else:
            title = f"{monitor.name}: TLS certificate expires {_in_days(left)}"
            summary = (
                f"The TLS certificate of {host} expires at {when} "
                f"({level.value}: {left} whole day(s) left). Renew it before it expires."
            )
    return Alert(
        AlertEvent.TLS_EXPIRY,
        title,
        severity,
        summary,
        now,
        monitor=monitor,
        tls=AlertTls(level, expires_at, left),
    )


def _truncate(text: str, limit: int = CHAT_TEXT_LIMIT) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def chat_text(alert: Alert) -> str:
    """The plain-text message for chat webhooks: severity and title, summary, monitor."""
    lines = [f"[PulseOps] {alert.severity.value.upper()}: {alert.title}", alert.summary]
    if alert.monitor is not None:
        lines.append(f"Monitor: {alert.monitor.name} ({alert.monitor.url})")
    return _truncate("\n".join(lines))


def _slack_escape(text: str) -> str:
    """Escape the three characters Slack's ``text`` treats as markup (``&``, ``<``, ``>``)."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _incident_part(incident: IncidentRead) -> JsonObject:
    return incident.model_dump(
        mode="json",
        include={
            "id",
            "status",
            "title",
            "opened_at",
            "resolved_at",
            "acknowledged_at",
            "reopen_count",
            "failed_probe_count",
            "last_error",
        },
    )


def _audit_part(report: AuditReportRead) -> JsonObject:
    # Aggregates only: finding evidence (client IPs, paths) stays in the report (§15).
    part = report.model_dump(
        mode="json",
        include={
            "id",
            "source_name",
            "log_format",
            "status",
            "max_severity",
            "lines_total",
            "lines_parsed",
            "lines_rejected",
            "window_start",
            "window_end",
        },
    )
    part["findings"] = [
        finding.model_dump(mode="json", include={"rule_id", "severity", "title", "detail"})
        for finding in report.findings
    ]
    return part


def _tls_part(tls: AlertTls) -> JsonObject:
    return {
        "alert_level": tls.alert_level.value,
        "expires_at": _iso_z(tls.expires_at) if tls.expires_at is not None else None,
        "days_left": tls.days_left,
    }


def alert_payload(alert: Alert) -> JsonObject:
    """The JSON body POSTed to the webhook (§8.6)."""
    text = chat_text(alert)
    return {
        "source": "pulseops",
        "version": __version__,
        "event": alert.event.value,
        "title": alert.title,
        "severity": alert.severity.value,
        "summary": alert.summary,
        "timestamp": _iso_z(alert.occurred_at),
        "monitor": (
            {"id": str(alert.monitor.id), "name": alert.monitor.name, "url": alert.monitor.url}
            if alert.monitor is not None
            else None
        ),
        "incident": _incident_part(alert.incident) if alert.incident is not None else None,
        "audit_report": (
            _audit_part(alert.audit_report) if alert.audit_report is not None else None
        ),
        "tls": _tls_part(alert.tls) if alert.tls is not None else None,
        # Chat renderings: Discord reads `content`, Slack reads `text`. Mentions are disabled
        # so no monitor name, error text or file name can ever ping a channel.
        "content": text,
        "text": _slack_escape(text),
        "allowed_mentions": {"parse": []},
    }


# --- notifiers ------------------------------------------------------------------------


class AlertNotifier(Protocol):
    """Accepts alerts without blocking the caller. Must be called from a running event loop."""

    def notify(self, alert: Alert) -> None:
        """Queue ``alert`` for delivery; never raises for delivery problems."""
        ...


class NullNotifier:
    """The notifier when no webhook is configured: discards every alert."""

    def notify(self, alert: Alert) -> None:
        """Discard ``alert``."""


class WebhookNotifier:
    """POST each alert to one webhook URL from a background task (best effort, §8.6)."""

    def __init__(
        self,
        client: httpx.AsyncClient,
        url: str,
        *,
        timeout: float = ALERT_TIMEOUT_SECONDS,
        max_pending: int = MAX_PENDING_ALERTS,
    ) -> None:
        self._client = client
        self._url = url
        # Logged instead of the URL, whose path may hold the webhook's secret.
        self._host = urlsplit(url).hostname or ""
        self._timeout = timeout
        self._max_pending = max_pending
        self._tasks: set[asyncio.Task[bool]] = set()

    @property
    def pending(self) -> int:
        """How many deliveries are in flight."""
        return len(self._tasks)

    def notify(self, alert: Alert) -> None:
        """Start delivering ``alert`` in the background and return at once."""
        if len(self._tasks) >= self._max_pending:
            log_event(
                logger,
                "alert.dropped",
                level=logging.WARNING,
                alert_event=alert.event.value,
                pending=len(self._tasks),
            )
            return
        task = asyncio.get_running_loop().create_task(
            self._deliver(alert.event, alert_payload(alert)), name=f"alert:{alert.event.value}"
        )
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def deliver(self, alert: Alert) -> bool:
        """Deliver ``alert`` now and return whether the webhook answered 2xx."""
        return await self._deliver(alert.event, alert_payload(alert))

    async def _deliver(self, event: AlertEvent, payload: JsonObject) -> bool:
        try:
            async with (
                asyncio.timeout(self._timeout),
                # Streamed and never read: the answer's body is irrelevant and may be large.
                self._client.stream("POST", self._url, json=payload) as response,
            ):
                status_code, success = response.status_code, response.is_success
        except (httpx.HTTPError, httpx.InvalidURL, TimeoutError) as exc:
            self._log_failure(event, error_class=type(exc).__name__)
            return False
        if not success:
            self._log_failure(event, status_code=status_code)
            return False
        log_event(
            logger, "alert.sent", alert_event=event.value, host=self._host, status_code=status_code
        )
        return True

    def _log_failure(self, event: AlertEvent, **fields: object) -> None:
        log_event(
            logger,
            "alert.failed",
            level=logging.WARNING,
            alert_event=event.value,
            host=self._host,
            **fields,
        )

    async def aclose(self, grace_seconds: float = ALERT_SHUTDOWN_GRACE_SECONDS) -> None:
        """Wait up to ``grace_seconds`` for deliveries in flight, then cancel the rest."""
        pending = set(self._tasks)
        if not pending:
            return
        _, unfinished = await asyncio.wait(pending, timeout=grace_seconds)
        for task in unfinished:
            task.cancel()
        if unfinished:
            await asyncio.wait(unfinished)
            log_event(logger, "alert.cancelled", level=logging.WARNING, cancelled=len(unfinished))


@asynccontextmanager
async def open_alert_notifier(settings: Settings) -> AsyncIterator[AlertNotifier]:
    """Yield the notifier for ``PULSEOPS_ALERT_WEBHOOK_URL``; drain and close it on exit.

    An empty URL yields a :class:`NullNotifier`. Otherwise a :class:`WebhookNotifier` with
    its own client: TLS verified, no redirects followed, a 5 s timeout.
    """
    url = settings.alert_webhook_url.get_secret_value()
    if not url:
        yield NullNotifier()
        return
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(ALERT_TIMEOUT_SECONDS),
        follow_redirects=False,
        headers={"User-Agent": USER_AGENT},
    ) as client:
        notifier = WebhookNotifier(client, url)
        try:
            yield notifier
        finally:
            await notifier.aclose()
