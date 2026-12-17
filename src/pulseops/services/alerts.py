"""Outbound webhook alerts: incidents, live-audit findings, TLS expiry (ARCHITECTURE §8.6).

Callers build an :class:`Alert` with the pure builders here, **after** their transaction has
committed, and hand it to an :class:`AlertNotifier`. The webhook notifier posts it from a
background task, so a slow or failing webhook can never delay or roll back a probe, incident
or audit transaction. Delivery retries transient failures (network and timeout errors, HTTP 429
and 5xx) up to three attempts with a 1 s, then 2 s backoff, and every finished delivery is
recorded once in ``alert_deliveries`` (ADR-13). Closing the notifier wakes deliveries waiting
between retries at once, so shutdown never waits for a backoff.

The payload is one JSON object. Its ``content`` (Discord) and ``text`` (Slack) fields carry a
ready-to-read message, so a chat incoming webhook renders it without any adapter.
"""

import asyncio
import http
import logging
import math
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final, Protocol
from urllib.parse import urlsplit

import httpx
from sqlalchemy.exc import SQLAlchemyError

from pulseops import __version__
from pulseops.core.clock import Clock, SystemClock
from pulseops.core.config import Settings
from pulseops.core.errors import PulseOpsError
from pulseops.core.logging import log_event
from pulseops.domain.enums import (
    AlertDeliveryStatus,
    AlertEvent,
    AuditStatus,
    Severity,
    TlsAlertLevel,
)
from pulseops.domain.incident_policy import Action
from pulseops.schemas.audits import AuditReportRead
from pulseops.schemas.incidents import IncidentRead

logger = logging.getLogger(__name__)

type Sleep = Callable[[float], Awaitable[None]]

# Hard deadline for one attempt: connect, send and the response status line.
ALERT_TIMEOUT_SECONDS: Final = 5.0
# Attempts per alert: the first one plus two retries (ADR-13).
ALERT_MAX_ATTEMPTS: Final = 3
# The wait before retry n is ALERT_RETRY_BACKOFF_SECONDS * 2 ** (n - 1): 1 s, then 2 s.
ALERT_RETRY_BACKOFF_SECONDS: Final = 1.0
# Stored lengths: `alert_deliveries.title` holds 256 characters, `error_summary` 512.
TITLE_LIMIT: Final = 256
ERROR_SUMMARY_LIMIT: Final = 256
# A part of the webhook URL shorter than this is not scrubbed (it would mangle plain words).
_MIN_SECRET_PART: Final = 8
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


def webhook_test_alert(now: datetime) -> Alert:
    """The harmless ``alert.test`` alert: proves the webhook works and asks for no action."""
    return Alert(
        AlertEvent.TEST,
        "PulseOps test alert",
        Severity.INFO,
        "This is a test alert from PulseOps to confirm that the alert webhook works. "
        "No action is needed.",
        now,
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


# --- delivery outcome, retry classification, error summaries -----------------------------


@dataclass(frozen=True, slots=True)
class DeliveryOutcome:
    """How one alert's delivery ended, as ``alert_deliveries`` records it (ADR-13)."""

    id: uuid.UUID
    event_type: AlertEvent
    severity: Severity
    title: str
    monitor_id: uuid.UUID | None
    monitor_name: str | None
    status: AlertDeliveryStatus
    attempts: int
    http_status: int | None  # the final attempt's HTTP status, if it got an answer
    error_summary: str | None  # sanitized: never the webhook URL or any part of it
    created_at: datetime
    completed_at: datetime

    @property
    def delivered(self) -> bool:
        """Whether the webhook answered 2xx."""
        return self.status is AlertDeliveryStatus.DELIVERED


class DeliveryRecorder(Protocol):
    """Persists a finished delivery (``AlertDeliveryService`` in production)."""

    async def record(self, outcome: DeliveryOutcome) -> None:
        """Store ``outcome``; may raise ``PulseOpsError`` or ``SQLAlchemyError``."""
        ...


# Transient errors worth another attempt; anything else (an invalid URL, an unsupported
# scheme, a local protocol error) fails the same way every time.
_RETRYABLE_ERRORS: Final = (
    httpx.TimeoutException,
    httpx.NetworkError,
    httpx.RemoteProtocolError,
    TimeoutError,
)


def is_retryable_status(status_code: int) -> bool:
    """HTTP 429 and 5xx are transient; any other non-2xx answer is final (ADR-13)."""
    return status_code == http.HTTPStatus.TOO_MANY_REQUESTS or 500 <= status_code <= 599


def is_retryable_error(exc: BaseException) -> bool:
    """Network errors, timeouts and a broken answer are transient (ADR-13)."""
    return isinstance(exc, _RETRYABLE_ERRORS)


def retry_delay(attempt: int, base: float = ALERT_RETRY_BACKOFF_SECONDS) -> float:
    """The wait after failed attempt ``attempt`` (1-based): ``base``, then ``2 * base``, ..."""
    return base * 2 ** (attempt - 1)


def describe_status(status_code: int) -> str:
    """``"HTTP 503 Service Unavailable"``: the code and its standard phrase, never the body."""
    try:
        phrase = http.HTTPStatus(status_code).phrase
    except ValueError:
        phrase = ""
    text = f"HTTP {status_code} {phrase}".rstrip()
    if 300 <= status_code < 400:
        text += " (redirects are not followed)"
    return text


def describe_error(exc: BaseException) -> str:
    """``"ConnectError: network error"``: the class and a fixed phrase, never ``str(exc)``.

    httpx error messages can quote the request URL, which holds the webhook's secret.
    """
    if isinstance(exc, httpx.TimeoutException | TimeoutError):
        what = "no answer in time"
    elif isinstance(exc, httpx.NetworkError):
        what = "network error"
    elif isinstance(exc, httpx.RemoteProtocolError):
        what = "protocol error"
    elif isinstance(exc, httpx.InvalidURL | httpx.UnsupportedProtocol):
        what = "invalid webhook URL"
    else:
        what = "request failed"
    return f"{type(exc).__name__}: {what}"


def url_secret_parts(url: str) -> list[str]:
    """The parts of a webhook URL that may carry its secret, longest first."""
    parts = urlsplit(url)
    path_and_query = parts.path + (f"?{parts.query}" if parts.query else "")
    candidates = {url, url.partition("://")[2], parts.path, parts.query, path_and_query}
    return sorted((part for part in candidates if len(part) >= _MIN_SECRET_PART), key=len)[::-1]


def sanitize_error_summary(text: str, secrets: Iterable[str]) -> str:
    """``text`` with every secret replaced by ``***``, no control characters, at most 256 long."""
    for secret in sorted((secret for secret in secrets if secret), key=len, reverse=True):
        text = text.replace(secret, "***")
    text = "".join(char if char.isprintable() else " " for char in text)
    return _truncate(text, ERROR_SUMMARY_LIMIT)


@dataclass(frozen=True, slots=True)
class _Attempt:
    """One POST: its HTTP status, or the error class and summary, and whether to retry."""

    ok: bool
    retryable: bool
    status_code: int | None = None
    error_class: str | None = None
    summary: str | None = None

    def log_fields(self) -> dict[str, object]:
        if self.status_code is not None:
            return {"status_code": self.status_code}
        return {"error_class": self.error_class}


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
    """POST each alert to one webhook from a background task, retrying transient failures.

    Every delivery ends in one :class:`DeliveryOutcome`, handed to ``recorder`` (if any) and
    logged as ``alert.sent`` or ``alert.failed``. Each retry logs ``alert.retrying``.
    """

    def __init__(
        self,
        client: httpx.AsyncClient,
        url: str,
        *,
        timeout: float = ALERT_TIMEOUT_SECONDS,
        max_pending: int = MAX_PENDING_ALERTS,
        max_attempts: int = ALERT_MAX_ATTEMPTS,
        backoff_seconds: float = ALERT_RETRY_BACKOFF_SECONDS,
        clock: Clock | None = None,
        sleep: Sleep = asyncio.sleep,
        recorder: DeliveryRecorder | None = None,
    ) -> None:
        self._client = client
        self._url = url
        # Logged instead of the URL, whose path may hold the webhook's secret.
        self._host = urlsplit(url).hostname or ""
        self._secrets = url_secret_parts(url)
        self._timeout = timeout
        self._max_pending = max_pending
        self._max_attempts = max(1, max_attempts)
        self._backoff = backoff_seconds
        self._clock: Clock = clock if clock is not None else SystemClock()
        self._sleep = sleep
        self._recorder = recorder
        self._closing = asyncio.Event()
        self._tasks: set[asyncio.Task[DeliveryOutcome]] = set()

    @property
    def pending(self) -> int:
        """How many deliveries are in flight (retry waits included)."""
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
            self.deliver(alert), name=f"alert:{alert.event.value}"
        )
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def deliver(self, alert: Alert) -> DeliveryOutcome:
        """Deliver ``alert`` now, with retries; record and return how it ended."""
        payload = alert_payload(alert)
        created_at = self._clock.now()
        attempts = 0
        abandoned = False
        while True:
            attempts += 1
            result = await self._attempt(payload)
            if result.ok or not result.retryable or attempts >= self._max_attempts:
                break
            delay = retry_delay(attempts, self._backoff)
            log_event(
                logger,
                "alert.retrying",
                level=logging.WARNING,
                alert_event=alert.event.value,
                host=self._host,
                attempt=attempts,
                delay_seconds=delay,
                **result.log_fields(),
            )
            if not await self._pause(delay):
                abandoned = True
                break
        outcome = self._outcome(alert, result, attempts, created_at, abandoned=abandoned)
        self._log_outcome(outcome, result, abandoned=abandoned)
        if self._recorder is not None:
            await self._record(self._recorder, outcome)
        return outcome

    async def _attempt(self, payload: JsonObject) -> _Attempt:
        try:
            async with (
                asyncio.timeout(self._timeout),
                # Streamed and never read: the answer's body is irrelevant and may be large.
                self._client.stream("POST", self._url, json=payload) as response,
            ):
                status_code, success = response.status_code, response.is_success
        except (httpx.HTTPError, httpx.InvalidURL, TimeoutError) as exc:
            return _Attempt(
                ok=False,
                retryable=is_retryable_error(exc),
                error_class=type(exc).__name__,
                summary=describe_error(exc),
            )
        if success:
            return _Attempt(ok=True, retryable=False, status_code=status_code)
        return _Attempt(
            ok=False,
            retryable=is_retryable_status(status_code),
            status_code=status_code,
            summary=describe_status(status_code),
        )

    async def _pause(self, delay: float) -> bool:
        """Wait ``delay`` seconds before a retry; ``False`` at once when the notifier closes."""
        if self._closing.is_set():
            return False
        sleeper = asyncio.ensure_future(self._sleep(delay))
        closer = asyncio.ensure_future(self._closing.wait())
        try:
            await asyncio.wait({sleeper, closer}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            sleeper.cancel()
            closer.cancel()
            await asyncio.wait({sleeper, closer})
        return not self._closing.is_set()

    def _outcome(
        self,
        alert: Alert,
        result: _Attempt,
        attempts: int,
        created_at: datetime,
        *,
        abandoned: bool,
    ) -> DeliveryOutcome:
        summary = result.summary
        if abandoned:
            summary = f"Retry abandoned at shutdown after {attempts} attempt(s); last: {summary}"
        return DeliveryOutcome(
            id=uuid.uuid4(),
            event_type=alert.event,
            severity=alert.severity,
            title=_truncate(alert.title, TITLE_LIMIT),
            monitor_id=alert.monitor.id if alert.monitor is not None else None,
            monitor_name=alert.monitor.name if alert.monitor is not None else None,
            status=AlertDeliveryStatus.DELIVERED if result.ok else AlertDeliveryStatus.FAILED,
            attempts=attempts,
            http_status=result.status_code,
            error_summary=(
                sanitize_error_summary(summary, self._secrets) if summary is not None else None
            ),
            created_at=created_at,
            completed_at=self._clock.now(),
        )

    def _log_outcome(self, outcome: DeliveryOutcome, result: _Attempt, *, abandoned: bool) -> None:
        fields: dict[str, object] = {
            "alert_event": outcome.event_type.value,
            "host": self._host,
            "attempts": outcome.attempts,
            **result.log_fields(),
        }
        if outcome.delivered:
            log_event(logger, "alert.sent", **fields)
            return
        if abandoned:
            fields["abandoned"] = True
        log_event(logger, "alert.failed", level=logging.WARNING, **fields)

    @staticmethod
    async def _record(recorder: DeliveryRecorder, outcome: DeliveryOutcome) -> None:
        """Hand ``outcome`` to the recorder; a storage failure is logged, never raised."""
        try:
            await recorder.record(outcome)
        except (PulseOpsError, SQLAlchemyError) as exc:
            log_event(
                logger,
                "alert.record_failed",
                level=logging.WARNING,
                alert_event=outcome.event_type.value,
                delivery_id=str(outcome.id),
                error_class=type(exc).__name__,
            )

    async def aclose(self, grace_seconds: float = ALERT_SHUTDOWN_GRACE_SECONDS) -> None:
        """Wake retry waits at once, give attempts in flight ``grace_seconds``, cancel the rest.

        A delivery woken from its backoff ends as ``failed`` (``abandoned``) and is still
        recorded, so shutdown never waits for a retry.
        """
        self._closing.set()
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
async def open_webhook_notifier(
    url: str,
    *,
    recorder: DeliveryRecorder | None = None,
    clock: Clock | None = None,
    sleep: Sleep = asyncio.sleep,
) -> AsyncIterator[WebhookNotifier]:
    """Yield a :class:`WebhookNotifier` for ``url`` with its own client; drain it on exit.

    The client verifies TLS, never follows redirects and times out after 5 s.
    """
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(ALERT_TIMEOUT_SECONDS),
        follow_redirects=False,
        headers={"User-Agent": USER_AGENT},
    ) as client:
        notifier = WebhookNotifier(client, url, recorder=recorder, clock=clock, sleep=sleep)
        try:
            yield notifier
        finally:
            await notifier.aclose()


@asynccontextmanager
async def open_alert_notifier(
    settings: Settings,
    *,
    recorder: DeliveryRecorder | None = None,
    clock: Clock | None = None,
    sleep: Sleep = asyncio.sleep,
) -> AsyncIterator[AlertNotifier]:
    """Yield the notifier for ``PULSEOPS_ALERT_WEBHOOK_URL``; drain and close it on exit.

    An empty URL yields a :class:`NullNotifier`. Otherwise a :class:`WebhookNotifier` that
    hands every finished delivery to ``recorder``.
    """
    url = settings.alert_webhook_url.get_secret_value()
    if not url:
        yield NullNotifier()
        return
    async with open_webhook_notifier(url, recorder=recorder, clock=clock, sleep=sleep) as notifier:
        yield notifier
