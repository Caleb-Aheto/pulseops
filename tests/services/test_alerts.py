"""Outbound webhook alerts (ARCHITECTURE §8.6): pure builders, the payload and the sender.

Every outbound request goes to a respx route (``assert_all_mocked=True``): no real network.
A hanging webhook waits on an ``asyncio.Event`` instead of sleeping, so no test waits.
"""

import asyncio
import json
import logging
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx
from tests.conftest import FROZEN_START, FrozenClock

from pulseops import __version__
from pulseops.domain.enums import (
    AlertDeliveryStatus,
    AlertEvent,
    AuditStatus,
    IncidentStatus,
    LogFormat,
    Severity,
    TlsAlertLevel,
)
from pulseops.domain.incident_policy import Action
from pulseops.schemas.audits import AuditReportRead
from pulseops.schemas.incidents import IncidentRead
from pulseops.services.alerts import (
    ALERT_MAX_ATTEMPTS,
    ALERT_TIMEOUT_SECONDS,
    CHAT_TEXT_LIMIT,
    ERROR_SUMMARY_LIMIT,
    RETRY_AFTER_LIMIT_SECONDS,
    TITLE_LIMIT,
    USER_AGENT,
    Alert,
    AlertMonitor,
    AlertTls,
    DeliveryOutcome,
    WebhookSender,
    alert_payload,
    audit_alert,
    chat_text,
    days_left,
    describe_error,
    describe_status,
    format_duration,
    incident_alert,
    is_retryable_error,
    is_retryable_status,
    open_webhook_sender,
    parse_retry_after,
    retry_delay,
    sanitize_error_summary,
    tls_alert,
    url_secret_parts,
    webhook_test_alert,
)

LOGGER = "pulseops.services.alerts"
WEBHOOK_URL = "https://hooks.example.test/services/T000/B000/secret-path-token"
DELIVERY_ID = uuid.UUID("44444444-4444-4444-8444-444444444444")
MONITOR = AlertMonitor(
    uuid.UUID("11111111-1111-4111-8111-111111111111"),
    "payments-api",
    "https://payments.example.test/health",
)


def make_incident(**values: object) -> IncidentRead:
    """An open incident of ``MONITOR``; ``values`` override any field."""
    data: dict[str, object] = {
        "id": uuid.UUID("22222222-2222-4222-8222-222222222222"),
        "monitor_id": MONITOR.id,
        "status": IncidentStatus.OPEN,
        "title": "payments-api is down: status_mismatch",
        "opened_at": FROZEN_START,
        "resolved_at": None,
        "acknowledged_at": None,
        "reopen_count": 0,
        "failed_probe_count": 3,
        "last_error": "HTTP 503 not in [200]",
        "opening_probe_run_id": None,
        "resolving_probe_run_id": None,
    }
    return IncidentRead.model_validate(data | values)


def make_report(severity: Severity = Severity.CRITICAL, **values: object) -> AuditReportRead:
    """A completed report of ``access.log`` with one finding per listed severity."""
    findings = [
        {
            "rule_id": "AUD002",
            "severity": "critical",
            "title": "Burst of server errors",
            "detail": "20 5xx responses in one minute.",
            "evidence": {"burst_minutes": 1, "clients": ["203.0.113.7"]},
        },
        {
            "rule_id": "AUD004",
            "severity": "warning",
            "title": "Sensitive path scan",
            "detail": "Requests to /.env.",
            "evidence": {"paths": [{"path": "/.env", "count": 2}]},
        },
    ]
    data: dict[str, object] = {
        "id": uuid.UUID("33333333-3333-4333-8333-333333333333"),
        "monitor_id": None,
        "source_name": "access.log",
        "source_sha256": "0" * 64,
        "source_bytes": 2048,
        "log_format": LogFormat.NGINX_COMBINED,
        "status": AuditStatus.COMPLETED,
        "max_severity": severity,
        "lines_total": 40,
        "lines_parsed": 40,
        "lines_rejected": 0,
        "window_start": FROZEN_START,
        "window_end": FROZEN_START + timedelta(minutes=1),
        "error_message": None,
        "created_at": FROZEN_START,
        "completed_at": FROZEN_START + timedelta(seconds=2),
        "summary": {"requests": 40},
        "findings": findings,
    }
    return AuditReportRead.model_validate(data | values)


def opened_alert() -> Alert:
    alert = incident_alert(Action.OPEN, MONITOR, make_incident(), FROZEN_START)
    assert alert is not None
    return alert


class FakeSleep:
    """An injected ``sleep`` that records each delay and returns at once (no real waits)."""

    def __init__(self) -> None:
        self.delays: list[float] = []

    async def __call__(self, seconds: float) -> None:
        self.delays.append(seconds)


@pytest.fixture
def sleeps() -> FakeSleep:
    return FakeSleep()


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    """A respx router that fails on any unmocked request."""
    with respx.mock(assert_all_mocked=True, assert_all_called=False) as mock:
        yield mock


def _records(caplog: pytest.LogCaptureFixture, event: str) -> list[logging.LogRecord]:
    return [record for record in caplog.records if getattr(record, "event", None) == event]


def _fields(record: logging.LogRecord) -> dict[str, object]:
    fields = getattr(record, "pulseops_fields", {})
    assert isinstance(fields, dict)
    return fields


# --- builders ------------------------------------------------------------------------------


def test_opened_incident_alert_is_critical_and_names_the_failure():
    alert = opened_alert()

    assert alert.event is AlertEvent.INCIDENT_OPENED
    assert alert.severity is Severity.CRITICAL
    assert alert.title == "payments-api is down: status_mismatch"
    assert alert.summary == (
        "payments-api failed 3 consecutive scheduled probe(s). Last error: HTTP 503 not in [200]."
    )
    assert alert.occurred_at == FROZEN_START
    assert alert.monitor == MONITOR


def test_reopened_incident_alert_counts_the_reopen():
    incident = make_incident(reopen_count=2, last_error=None)

    alert = incident_alert(Action.REOPEN, MONITOR, incident, FROZEN_START)

    assert alert is not None
    assert alert.event is AlertEvent.INCIDENT_REOPENED
    assert alert.severity is Severity.CRITICAL
    assert alert.title == "payments-api is down: status_mismatch (reopened)"
    assert "reopen #2" in alert.summary
    assert "Last error" not in alert.summary


def test_resolved_incident_alert_is_info_with_the_downtime():
    resolved_at = FROZEN_START + timedelta(minutes=4, seconds=30)
    incident = make_incident(status=IncidentStatus.RESOLVED, resolved_at=resolved_at)

    alert = incident_alert(Action.RESOLVE, MONITOR, incident, resolved_at)

    assert alert is not None
    assert alert.event is AlertEvent.INCIDENT_RESOLVED
    assert alert.severity is Severity.INFO
    assert alert.title == "payments-api has recovered"
    assert alert.summary == "payments-api is up again after 4m 30s of downtime (3 failed probe(s))."


@pytest.mark.parametrize("action", [Action.NONE, Action.EXTEND])
def test_extend_and_none_never_alert(action: Action):
    assert incident_alert(action, MONITOR, make_incident(), FROZEN_START) is None


@pytest.mark.parametrize("severity", [Severity.WARNING, Severity.CRITICAL])
def test_audit_alert_fires_for_warning_and_critical_reports(severity: Severity):
    alert = audit_alert(make_report(severity), MONITOR)

    assert alert is not None
    assert alert.event is AlertEvent.AUDIT_FINDINGS
    assert alert.severity is severity
    assert alert.title == f"Log audit of access.log: {severity.value} findings"
    assert alert.summary == (
        "2 finding(s) in 40 line(s) of access.log: AUD002 Burst of server errors (critical), "
        "AUD004 Sensitive path scan (warning)."
    )
    assert alert.occurred_at == FROZEN_START + timedelta(seconds=2)
    assert alert.monitor == MONITOR


@pytest.mark.parametrize("severity", [Severity.NONE, Severity.INFO])
def test_audit_alert_skips_info_and_clean_reports(severity: Severity):
    assert audit_alert(make_report(severity), None) is None


def test_audit_alert_skips_reports_that_did_not_complete():
    assert audit_alert(make_report(status=AuditStatus.FAILED), None) is None


def test_audit_alert_falls_back_to_the_creation_time():
    alert = audit_alert(make_report(completed_at=None), None)

    assert alert is not None
    assert alert.occurred_at == FROZEN_START
    assert alert.monitor is None


@pytest.mark.parametrize(
    ("duration", "text"),
    [
        (timedelta(0), "0s"),
        (timedelta(seconds=7), "7s"),
        (timedelta(minutes=5, seconds=6), "5m 6s"),
        (timedelta(minutes=5), "5m"),
        (timedelta(hours=3, minutes=4, seconds=59), "3h 4m"),
        (timedelta(days=1, hours=2, minutes=3), "1d 2h"),
        (timedelta(days=2, minutes=3), "2d"),
        (timedelta(seconds=-5), "0s"),
    ],
)
def test_format_duration_shows_at_most_two_units(duration: timedelta, text: str):
    assert format_duration(duration) == text


# --- TLS expiry (#48) ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("level", "expires_in", "severity", "title"),
    [
        (
            TlsAlertLevel.WARNING,
            timedelta(days=12, hours=5),
            Severity.WARNING,
            "payments-api: TLS certificate expires in 12 days",
        ),
        (
            TlsAlertLevel.CRITICAL,
            timedelta(days=1, hours=2),
            Severity.CRITICAL,
            "payments-api: TLS certificate expires in 1 day",
        ),
        (
            TlsAlertLevel.CRITICAL,
            timedelta(hours=3),
            Severity.CRITICAL,
            "payments-api: TLS certificate expires in less than a day",
        ),
        (
            TlsAlertLevel.EXPIRED,
            timedelta(days=-2),
            Severity.CRITICAL,
            "payments-api: TLS certificate has expired",
        ),
    ],
)
def test_tls_alert_names_the_level_the_host_and_the_exact_expiry(
    level: TlsAlertLevel, expires_in: timedelta, severity: Severity, title: str
):
    expires_at = FROZEN_START + expires_in

    alert = tls_alert(MONITOR, level, expires_at, FROZEN_START)

    assert alert is not None
    assert alert.event is AlertEvent.TLS_EXPIRY
    assert alert.severity is severity
    assert alert.title == title
    assert alert.occurred_at == FROZEN_START
    assert alert.monitor == MONITOR
    assert alert.tls == AlertTls(level, expires_at, days_left(expires_at, FROZEN_START))
    assert "payments.example.test" in alert.summary
    assert expires_at.isoformat().replace("+00:00", "Z") in alert.summary
    assert alert.incident is None
    assert alert.audit_report is None


def test_tls_alert_for_a_certificate_rejected_as_expired_has_no_date():
    alert = tls_alert(MONITOR, TlsAlertLevel.EXPIRED, None, FROZEN_START)

    assert alert is not None
    assert alert.severity is Severity.CRITICAL
    assert alert.title == "payments-api: TLS certificate has expired"
    assert "verification rejects it" in alert.summary
    assert alert.tls == AlertTls(TlsAlertLevel.EXPIRED, None, None)


def test_tls_alert_skips_none_and_levels_without_a_date():
    in_sixty_days = FROZEN_START + timedelta(days=60)

    assert tls_alert(MONITOR, TlsAlertLevel.NONE, in_sixty_days, FROZEN_START) is None
    assert tls_alert(MONITOR, TlsAlertLevel.WARNING, None, FROZEN_START) is None
    assert tls_alert(MONITOR, TlsAlertLevel.CRITICAL, None, FROZEN_START) is None


@pytest.mark.parametrize(
    ("expires_in", "days"),
    [
        (timedelta(days=64, hours=23), 64),
        (timedelta(hours=23), 0),
        (timedelta(0), 0),
        (timedelta(seconds=-1), -1),
        (timedelta(days=-2, hours=1), -2),
    ],
)
def test_days_left_rounds_down_to_whole_days(expires_in: timedelta, days: int):
    assert days_left(FROZEN_START + expires_in, FROZEN_START) == days


def test_tls_payload_carries_the_level_the_expiry_and_the_days_left():
    expires_at = FROZEN_START + timedelta(days=5, hours=6)
    alert = tls_alert(MONITOR, TlsAlertLevel.CRITICAL, expires_at, FROZEN_START)
    assert alert is not None

    payload = alert_payload(alert, DELIVERY_ID)

    assert payload["event"] == "tls.expiry"
    assert payload["severity"] == "critical"
    assert payload["tls"] == {
        "alert_level": "critical",
        "expires_at": "2026-01-06T18:00:00Z",
        "days_left": 5,
    }
    assert payload["incident"] is None
    assert payload["audit_report"] is None
    assert payload["monitor"] == {
        "id": str(MONITOR.id),
        "name": "payments-api",
        "url": "https://payments.example.test/health",
    }
    assert str(payload["content"]).startswith(
        "[PulseOps] CRITICAL: payments-api: TLS certificate expires in 5 days\n"
    )
    json.dumps(payload)  # serialisable as is


def test_tls_payload_of_an_undated_expiry_has_null_date_fields():
    alert = tls_alert(MONITOR, TlsAlertLevel.EXPIRED, None, FROZEN_START)
    assert alert is not None

    assert alert_payload(alert, DELIVERY_ID)["tls"] == {
        "alert_level": "expired",
        "expires_at": None,
        "days_left": None,
    }


# --- payload -------------------------------------------------------------------------------


def test_incident_payload_has_the_documented_shape():
    payload = alert_payload(opened_alert(), DELIVERY_ID)

    assert payload["id"] == str(DELIVERY_ID)
    assert set(payload) == {
        "id",
        "source",
        "version",
        "event",
        "title",
        "severity",
        "summary",
        "timestamp",
        "monitor",
        "incident",
        "audit_report",
        "tls",
        "content",
        "text",
        "allowed_mentions",
    }
    assert payload["tls"] is None
    assert payload["source"] == "pulseops"
    assert payload["version"] == __version__
    assert payload["event"] == "incident.opened"
    assert payload["severity"] == "critical"
    assert payload["timestamp"] == "2026-01-01T12:00:00Z"
    assert payload["monitor"] == {
        "id": str(MONITOR.id),
        "name": "payments-api",
        "url": "https://payments.example.test/health",
    }
    assert payload["incident"] == {
        "id": "22222222-2222-4222-8222-222222222222",
        "status": "open",
        "title": "payments-api is down: status_mismatch",
        "opened_at": "2026-01-01T12:00:00Z",
        "resolved_at": None,
        "acknowledged_at": None,
        "reopen_count": 0,
        "failed_probe_count": 3,
        "last_error": "HTTP 503 not in [200]",
    }
    assert payload["audit_report"] is None
    assert payload["allowed_mentions"] == {"parse": []}
    json.dumps(payload)  # JSON-ready as is


def test_payload_content_and_text_render_in_discord_and_slack():
    payload = alert_payload(opened_alert(), DELIVERY_ID)

    assert payload["content"] == (
        "[PulseOps] CRITICAL: payments-api is down: status_mismatch\n"
        "payments-api failed 3 consecutive scheduled probe(s). Last error: HTTP 503 not in [200].\n"
        "Monitor: payments-api (https://payments.example.test/health)"
    )
    assert payload["text"] == payload["content"]


def test_slack_text_escapes_its_control_characters():
    incident = make_incident(last_error="<b>bad</b> & worse")
    alert = incident_alert(Action.OPEN, MONITOR, incident, FROZEN_START)
    assert alert is not None

    payload = alert_payload(alert, DELIVERY_ID)

    assert "<b>bad</b> & worse" in str(payload["content"])
    assert "&lt;b&gt;bad&lt;/b&gt; &amp; worse" in str(payload["text"])


def test_audit_payload_lists_findings_without_their_evidence():
    alert = audit_alert(make_report(), None)
    assert alert is not None

    payload = alert_payload(alert, DELIVERY_ID)

    report = payload["audit_report"]
    assert isinstance(report, dict)
    assert report["id"] == "33333333-3333-4333-8333-333333333333"
    assert report["max_severity"] == "critical"
    assert report["log_format"] == "nginx_combined"
    assert report["window_end"] == "2026-01-01T12:01:00Z"
    assert report["findings"] == [
        {
            "rule_id": "AUD002",
            "severity": "critical",
            "title": "Burst of server errors",
            "detail": "20 5xx responses in one minute.",
        },
        {
            "rule_id": "AUD004",
            "severity": "warning",
            "title": "Sensitive path scan",
            "detail": "Requests to /.env.",
        },
    ]
    assert "203.0.113.7" not in json.dumps(payload)
    assert payload["monitor"] is None
    assert payload["incident"] is None
    assert "Monitor:" not in str(payload["content"])


def test_chat_text_is_capped_at_the_discord_limit():
    alert = Alert(
        AlertEvent.AUDIT_FINDINGS,
        "t",
        Severity.WARNING,
        "x" * 5000,
        datetime(2026, 1, 1, tzinfo=UTC),
    )

    text = chat_text(alert)

    assert len(text) == CHAT_TEXT_LIMIT
    assert text.endswith("…")


# --- WebhookSender ---------------------------------------------------------------------------


async def test_deliver_posts_the_payload_as_json(
    router: respx.MockRouter, caplog: pytest.LogCaptureFixture
):
    route = router.post(WEBHOOK_URL).mock(return_value=httpx.Response(204))
    alert = opened_alert()

    async with httpx.AsyncClient() as client:
        with caplog.at_level(logging.INFO, logger=LOGGER):
            outcome = await WebhookSender(client, WEBHOOK_URL).deliver(alert)

    assert outcome.delivered is True
    assert (outcome.attempts, outcome.http_status, outcome.error_summary) == (1, 204, None)
    request = route.calls.last.request
    assert request.headers["content-type"] == "application/json"
    assert json.loads(request.content) == alert_payload(alert, outcome.id)
    [sent] = _records(caplog, "alert.sent")
    assert _fields(sent) == {
        "alert_event": "incident.opened",
        "host": "hooks.example.test",
        "attempts": 1,
        "status_code": 204,
    }
    assert WEBHOOK_URL not in caplog.text
    assert "secret-path-token" not in caplog.text


@pytest.mark.parametrize(
    ("response", "attempts", "fields"),
    [
        (httpx.Response(500), 3, {"status_code": 500}),
        (httpx.Response(404), 1, {"status_code": 404}),
        (httpx.Response(302, headers={"Location": "https://x.test/"}), 1, {"status_code": 302}),
        (httpx.ConnectError("refused"), 3, {"error_class": "ConnectError"}),
        (httpx.ReadTimeout("slow"), 3, {"error_class": "ReadTimeout"}),
    ],
)
async def test_failed_delivery_logs_a_warning_and_returns_a_failed_outcome(
    router: respx.MockRouter,
    caplog: pytest.LogCaptureFixture,
    sleeps: FakeSleep,
    response: httpx.Response | Exception,
    attempts: int,
    fields: dict[str, object],
):
    route = router.post(WEBHOOK_URL)
    if isinstance(response, Exception):
        route.mock(side_effect=response)
    else:
        route.mock(return_value=response)

    async with httpx.AsyncClient() as client:
        sender = WebhookSender(client, WEBHOOK_URL, sleep=sleeps)
        with caplog.at_level(logging.INFO, logger=LOGGER):
            outcome = await sender.deliver(opened_alert())

    assert outcome.delivered is False
    assert outcome.attempts == attempts
    assert route.call_count == attempts
    [failed] = _records(caplog, "alert.failed")
    assert failed.levelno == logging.WARNING
    assert _fields(failed) == {
        "alert_event": "incident.opened",
        "host": "hooks.example.test",
        "attempts": attempts,
        **fields,
    }
    assert not _records(caplog, "alert.sent")
    assert "secret-path-token" not in caplog.text


async def test_delivery_past_the_deadline_is_abandoned(
    router: respx.MockRouter, caplog: pytest.LogCaptureFixture, sleeps: FakeSleep
):
    gate = asyncio.Event()

    async def hang(request: httpx.Request) -> httpx.Response:
        await gate.wait()
        return httpx.Response(204)

    router.post(WEBHOOK_URL).mock(side_effect=hang)

    async with httpx.AsyncClient() as client:
        sender = WebhookSender(client, WEBHOOK_URL, timeout=0, sleep=sleeps)
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            outcome = await sender.deliver(opened_alert())

    assert outcome.delivered is False
    assert outcome.error_summary == "TimeoutError: no answer in time"
    [failed] = _records(caplog, "alert.failed")
    assert _fields(failed)["error_class"] == "TimeoutError"
    assert _fields(failed)["attempts"] == 3  # a deadline miss is transient: retried


async def test_open_webhook_sender_names_pulseops_and_never_follows_redirects(
    router: respx.MockRouter, caplog: pytest.LogCaptureFixture
):
    route = router.post(WEBHOOK_URL).mock(
        return_value=httpx.Response(307, headers={"Location": "https://elsewhere.example.test/"})
    )

    async with open_webhook_sender(WEBHOOK_URL) as sender:
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            assert (await sender.deliver(opened_alert())).delivered is False

    [failed] = _records(caplog, "alert.failed")
    assert _fields(failed)["status_code"] == 307
    assert route.calls.last.request.headers["user-agent"] == USER_AGENT


# --- #50: retries, delivery outcomes, secret scrubbing ---------------------------------------


@pytest.mark.parametrize(
    ("status_code", "retryable"),
    [
        (429, True),
        (500, True),
        (502, True),
        (503, True),
        (599, True),
        (400, False),
        (401, False),
        (403, False),
        (404, False),
        (408, False),
        (410, False),
        (422, False),
        (301, False),
        (307, False),
    ],
)
def test_only_429_and_5xx_answers_are_retryable(status_code: int, retryable: bool):
    assert is_retryable_status(status_code) is retryable


@pytest.mark.parametrize(
    ("error", "retryable"),
    [
        (httpx.ConnectError("refused"), True),
        (httpx.ConnectTimeout("slow"), True),
        (httpx.ReadTimeout("slow"), True),
        (httpx.WriteError("reset"), True),
        (httpx.RemoteProtocolError("bad answer"), True),
        (TimeoutError(), True),
        (httpx.UnsupportedProtocol("ftp"), False),
        (httpx.LocalProtocolError("bad request"), False),
        (httpx.InvalidURL("bad"), False),
    ],
)
def test_only_network_timeout_and_protocol_errors_are_retryable(error: Exception, retryable: bool):
    assert is_retryable_error(error) is retryable


def test_backoff_doubles_from_one_second():
    assert [retry_delay(attempt) for attempt in (1, 2, 3)] == [1.0, 2.0, 4.0]
    assert ALERT_MAX_ATTEMPTS == 3
    assert ALERT_TIMEOUT_SECONDS == 5.0


async def test_a_transient_failure_is_retried_until_the_webhook_accepts(
    router: respx.MockRouter, caplog: pytest.LogCaptureFixture, sleeps: FakeSleep
):
    route = router.post(WEBHOOK_URL).mock(
        side_effect=[httpx.Response(503), httpx.ConnectError("refused"), httpx.Response(204)]
    )

    async with httpx.AsyncClient() as client:
        sender = WebhookSender(client, WEBHOOK_URL, sleep=sleeps)
        with caplog.at_level(logging.INFO, logger=LOGGER):
            outcome = await sender.deliver(opened_alert())

    assert outcome.delivered is True
    assert (outcome.attempts, outcome.http_status, outcome.error_summary) == (3, 204, None)
    assert route.call_count == 3
    assert sleeps.delays == [1.0, 2.0]
    assert [_fields(record) for record in _records(caplog, "alert.retrying")] == [
        {
            "alert_event": "incident.opened",
            "host": "hooks.example.test",
            "attempt": 1,
            "delay_seconds": 1.0,
            "status_code": 503,
        },
        {
            "alert_event": "incident.opened",
            "host": "hooks.example.test",
            "attempt": 2,
            "delay_seconds": 2.0,
            "error_class": "ConnectError",
        },
    ]
    [sent] = _records(caplog, "alert.sent")
    assert _fields(sent)["attempts"] == 3
    assert not _records(caplog, "alert.failed")


async def test_429_is_retried_at_most_three_times_in_total(
    router: respx.MockRouter, sleeps: FakeSleep
):
    route = router.post(WEBHOOK_URL).mock(return_value=httpx.Response(429))

    async with httpx.AsyncClient() as client:
        outcome = await WebhookSender(client, WEBHOOK_URL, sleep=sleeps).deliver(opened_alert())

    assert route.call_count == 3
    assert sleeps.delays == [1.0, 2.0]
    assert outcome.status is AlertDeliveryStatus.FAILED
    assert (outcome.attempts, outcome.http_status) == (3, 429)
    assert outcome.error_summary == "HTTP 429 Too Many Requests"


@pytest.mark.parametrize(
    ("status_code", "summary"),
    [
        (400, "HTTP 400 Bad Request"),
        (401, "HTTP 401 Unauthorized"),
        (404, "HTTP 404 Not Found"),
        (301, "HTTP 301 Moved Permanently (redirects are not followed)"),
    ],
)
async def test_other_non_2xx_answers_fail_at_once_without_a_retry(
    router: respx.MockRouter, sleeps: FakeSleep, status_code: int, summary: str
):
    route = router.post(WEBHOOK_URL).mock(return_value=httpx.Response(status_code))

    async with httpx.AsyncClient() as client:
        outcome = await WebhookSender(client, WEBHOOK_URL, sleep=sleeps).deliver(opened_alert())

    assert route.call_count == 1
    assert sleeps.delays == []
    assert (outcome.attempts, outcome.http_status, outcome.error_summary) == (
        1,
        status_code,
        summary,
    )


async def test_the_outcome_describes_the_alert_and_its_timing(
    router: respx.MockRouter, sleeps: FakeSleep
):
    router.post(WEBHOOK_URL).mock(return_value=httpx.Response(200))
    clock = FrozenClock()

    async with httpx.AsyncClient() as client:
        sender = WebhookSender(client, WEBHOOK_URL, sleep=sleeps, clock=clock)
        outcome = await sender.deliver(opened_alert())

    assert isinstance(outcome, DeliveryOutcome)
    assert outcome.event_type is AlertEvent.INCIDENT_OPENED
    assert outcome.severity is Severity.CRITICAL
    assert outcome.title == "payments-api is down: status_mismatch"
    assert (outcome.monitor_id, outcome.monitor_name) == (MONITOR.id, MONITOR.name)
    assert outcome.created_at == outcome.completed_at == FROZEN_START


async def test_a_long_title_is_cut_to_the_stored_length(router: respx.MockRouter):
    router.post(WEBHOOK_URL).mock(return_value=httpx.Response(200))
    alert = Alert(AlertEvent.TEST, "x" * 400, Severity.INFO, "summary", FROZEN_START)

    async with httpx.AsyncClient() as client:
        outcome = await WebhookSender(client, WEBHOOK_URL).deliver(alert)

    assert len(outcome.title) == TITLE_LIMIT
    assert outcome.title.endswith("…")


# The webhook URL as httpx would quote it in an error message.
SECRET_MESSAGE = f"[Errno 111] Connection refused for url '{WEBHOOK_URL}'"


async def test_error_summaries_and_logs_never_contain_the_webhook_url(
    router: respx.MockRouter, caplog: pytest.LogCaptureFixture, sleeps: FakeSleep
):
    router.post(WEBHOOK_URL).mock(side_effect=httpx.ConnectError(SECRET_MESSAGE))

    async with httpx.AsyncClient() as client:
        sender = WebhookSender(client, WEBHOOK_URL, sleep=sleeps)
        with caplog.at_level(logging.DEBUG, logger=LOGGER):
            outcome = await sender.deliver(opened_alert())

    assert outcome.error_summary == "ConnectError: network error"
    for text in (caplog.text, repr(outcome)):
        assert "secret-path-token" not in text
        assert "/services/T000" not in text


def test_url_secret_parts_cover_the_url_its_path_and_its_query():
    url = "https://hooks.example.test/api/webhooks/123/abcdefgh?token=sup3rs3cret"

    parts = url_secret_parts(url)

    assert parts[0] == url  # longest first, so the whole URL is replaced before its parts
    assert "/api/webhooks/123/abcdefgh" in parts
    assert "token=sup3rs3cret" in parts
    assert "/api/webhooks/123/abcdefgh?token=sup3rs3cret" in parts
    assert all(len(part) >= 8 for part in parts)


def test_sanitize_error_summary_scrubs_secrets_control_characters_and_length():
    secrets = url_secret_parts(WEBHOOK_URL)

    text = sanitize_error_summary(
        f"failed {WEBHOOK_URL}\nthen /services/T000/B000/secret-path-token", secrets
    )

    assert text == "failed *** then ***"
    assert len(sanitize_error_summary("y" * 1000, secrets)) == ERROR_SUMMARY_LIMIT
    assert sanitize_error_summary("plain", []) == "plain"


@pytest.mark.parametrize(
    ("error", "summary"),
    [
        (httpx.ConnectError(SECRET_MESSAGE), "ConnectError: network error"),
        (httpx.ReadTimeout(SECRET_MESSAGE), "ReadTimeout: no answer in time"),
        (TimeoutError(), "TimeoutError: no answer in time"),
        (httpx.RemoteProtocolError(SECRET_MESSAGE), "RemoteProtocolError: protocol error"),
        (httpx.UnsupportedProtocol(SECRET_MESSAGE), "UnsupportedProtocol: invalid webhook URL"),
        (httpx.LocalProtocolError(SECRET_MESSAGE), "LocalProtocolError: request failed"),
    ],
)
def test_describe_error_uses_the_class_never_the_message(error: Exception, summary: str):
    assert describe_error(error) == summary


def test_describe_status_names_the_standard_phrase_only():
    assert describe_status(503) == "HTTP 503 Service Unavailable"
    assert describe_status(299) == "HTTP 299"  # not a standard status: no phrase


def test_the_test_alert_is_harmless_info_without_a_monitor():
    alert = webhook_test_alert(FROZEN_START)
    payload = alert_payload(alert, DELIVERY_ID)

    assert payload["event"] == "alert.test"
    assert payload["severity"] == "info"
    assert payload["title"] == "PulseOps test alert"
    assert "No action is needed" in str(payload["summary"])
    assert payload["monitor"] is None
    assert payload["incident"] is None
    assert payload["timestamp"] == "2026-01-01T12:00:00Z"
    assert payload["allowed_mentions"] == {"parse": []}
    assert str(payload["content"]).startswith("[PulseOps] INFO: PulseOps test alert")
    assert payload["text"] == payload["content"]


# --- Retry-After (ADR-18) ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "seconds"),
    [
        ("120", 120.0),
        ("99999", RETRY_AFTER_LIMIT_SECONDS),
        ("Thu, 01 Jan 2026 12:02:00 GMT", 120.0),
        ("Thu, 01 Jan 2026 12:02:00 -0000", 120.0),  # no zone given: read as UTC
        ("Fri, 02 Jan 2026 12:00:00 GMT", RETRY_AFTER_LIMIT_SECONDS),
        ("Thu, 01 Jan 2026 11:59:00 GMT", None),  # already past
        ("0", None),
        ("-5", None),
        ("nan", None),
        ("inf", None),
        ("soon", None),
        ("", None),
        (None, None),
    ],
)
def test_retry_after_reads_seconds_and_dates_and_stops_at_an_hour(
    value: str | None, seconds: float | None
):
    assert parse_retry_after(value, FROZEN_START) == seconds


@pytest.mark.parametrize(
    ("status_code", "retry_after", "rate_limited"),
    [(429, 30.0, True), (503, 30.0, True), (500, None, False), (404, None, False)],
)
async def test_retry_after_counts_only_on_429_and_503(
    router: respx.MockRouter, status_code: int, retry_after: float | None, rate_limited: bool
):
    router.post(WEBHOOK_URL).mock(
        return_value=httpx.Response(status_code, headers={"Retry-After": "30"})
    )

    async with open_webhook_sender(WEBHOOK_URL, clock=FrozenClock()) as sender:
        attempt = await sender.attempt({})

    assert (attempt.retry_after, attempt.rate_limited) == (retry_after, rate_limited)


async def test_a_429_without_retry_after_still_counts_as_rate_limited(router: respx.MockRouter):
    router.post(WEBHOOK_URL).mock(return_value=httpx.Response(429))

    async with open_webhook_sender(WEBHOOK_URL) as sender:
        attempt = await sender.attempt({})

    assert (attempt.retry_after, attempt.rate_limited) == (None, True)
