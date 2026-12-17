"""Outbound webhook alerts (ARCHITECTURE §8.6): pure builders, the payload and the notifiers.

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
from pydantic import SecretStr
from tests.conftest import FROZEN_START

from pulseops import __version__
from pulseops.core.config import Settings
from pulseops.domain.enums import (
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
    CHAT_TEXT_LIMIT,
    USER_AGENT,
    Alert,
    AlertMonitor,
    AlertTls,
    NullNotifier,
    WebhookNotifier,
    alert_payload,
    audit_alert,
    chat_text,
    days_left,
    format_duration,
    incident_alert,
    open_alert_notifier,
    tls_alert,
)

LOGGER = "pulseops.services.alerts"
WEBHOOK_URL = "https://hooks.example.test/services/T000/B000/secret-path-token"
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

    payload = alert_payload(alert)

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

    assert alert_payload(alert)["tls"] == {
        "alert_level": "expired",
        "expires_at": None,
        "days_left": None,
    }


# --- payload -------------------------------------------------------------------------------


def test_incident_payload_has_the_documented_shape():
    payload = alert_payload(opened_alert())

    assert set(payload) == {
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
    payload = alert_payload(opened_alert())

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

    payload = alert_payload(alert)

    assert "<b>bad</b> & worse" in str(payload["content"])
    assert "&lt;b&gt;bad&lt;/b&gt; &amp; worse" in str(payload["text"])


def test_audit_payload_lists_findings_without_their_evidence():
    alert = audit_alert(make_report(), None)
    assert alert is not None

    payload = alert_payload(alert)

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


# --- WebhookNotifier ---------------------------------------------------------------------------


async def test_deliver_posts_the_payload_as_json(
    router: respx.MockRouter, caplog: pytest.LogCaptureFixture
):
    route = router.post(WEBHOOK_URL).mock(return_value=httpx.Response(204))
    alert = opened_alert()

    async with httpx.AsyncClient() as client:
        with caplog.at_level(logging.INFO, logger=LOGGER):
            delivered = await WebhookNotifier(client, WEBHOOK_URL).deliver(alert)

    assert delivered is True
    request = route.calls.last.request
    assert request.headers["content-type"] == "application/json"
    assert json.loads(request.content) == alert_payload(alert)
    [sent] = _records(caplog, "alert.sent")
    assert _fields(sent) == {
        "alert_event": "incident.opened",
        "host": "hooks.example.test",
        "status_code": 204,
    }
    assert WEBHOOK_URL not in caplog.text
    assert "secret-path-token" not in caplog.text


@pytest.mark.parametrize(
    ("response", "fields"),
    [
        (httpx.Response(500), {"status_code": 500}),
        (httpx.Response(404), {"status_code": 404}),
        (httpx.Response(302, headers={"Location": "https://x.test/"}), {"status_code": 302}),
        (httpx.ConnectError("refused"), {"error_class": "ConnectError"}),
        (httpx.ReadTimeout("slow"), {"error_class": "ReadTimeout"}),
    ],
)
async def test_failed_delivery_logs_a_warning_and_returns_false(
    router: respx.MockRouter,
    caplog: pytest.LogCaptureFixture,
    response: httpx.Response | Exception,
    fields: dict[str, object],
):
    route = router.post(WEBHOOK_URL)
    if isinstance(response, Exception):
        route.mock(side_effect=response)
    else:
        route.mock(return_value=response)

    async with httpx.AsyncClient() as client:
        with caplog.at_level(logging.INFO, logger=LOGGER):
            delivered = await WebhookNotifier(client, WEBHOOK_URL).deliver(opened_alert())

    assert delivered is False
    [failed] = _records(caplog, "alert.failed")
    assert failed.levelno == logging.WARNING
    assert _fields(failed) == {
        "alert_event": "incident.opened",
        "host": "hooks.example.test",
        **fields,
    }
    assert not _records(caplog, "alert.sent")
    assert "secret-path-token" not in caplog.text


async def test_delivery_past_the_deadline_is_abandoned(
    router: respx.MockRouter, caplog: pytest.LogCaptureFixture
):
    gate = asyncio.Event()

    async def hang(request: httpx.Request) -> httpx.Response:
        await gate.wait()
        return httpx.Response(204)

    router.post(WEBHOOK_URL).mock(side_effect=hang)

    async with httpx.AsyncClient() as client:
        notifier = WebhookNotifier(client, WEBHOOK_URL, timeout=0)
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            delivered = await notifier.deliver(opened_alert())

    assert delivered is False
    [failed] = _records(caplog, "alert.failed")
    assert _fields(failed)["error_class"] == "TimeoutError"


async def test_notify_returns_before_the_webhook_answers(router: respx.MockRouter):
    gate = asyncio.Event()

    async def hang(request: httpx.Request) -> httpx.Response:
        await gate.wait()
        return httpx.Response(200)

    route = router.post(WEBHOOK_URL).mock(side_effect=hang)

    async with httpx.AsyncClient() as client:
        notifier = WebhookNotifier(client, WEBHOOK_URL)
        notifier.notify(opened_alert())  # synchronous: it cannot wait for the webhook

        assert notifier.pending == 1
        gate.set()
        await notifier.aclose()

    assert notifier.pending == 0
    assert route.call_count == 1


async def test_a_full_backlog_drops_new_alerts(
    router: respx.MockRouter, caplog: pytest.LogCaptureFixture
):
    gate = asyncio.Event()

    async def hang(request: httpx.Request) -> httpx.Response:
        await gate.wait()
        return httpx.Response(200)

    router.post(WEBHOOK_URL).mock(side_effect=hang)

    async with httpx.AsyncClient() as client:
        notifier = WebhookNotifier(client, WEBHOOK_URL, max_pending=2)
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            for _ in range(3):
                notifier.notify(opened_alert())

        assert notifier.pending == 2
        gate.set()
        await notifier.aclose()

    [dropped] = _records(caplog, "alert.dropped")
    assert _fields(dropped) == {"alert_event": "incident.opened", "pending": 2}


async def test_aclose_cancels_deliveries_still_running_after_the_grace(
    router: respx.MockRouter, caplog: pytest.LogCaptureFixture
):
    async def hang(request: httpx.Request) -> httpx.Response:
        await asyncio.Event().wait()  # never answers
        msg = "the webhook was expected to hang"
        raise AssertionError(msg)

    router.post(WEBHOOK_URL).mock(side_effect=hang)

    async with httpx.AsyncClient() as client:
        notifier = WebhookNotifier(client, WEBHOOK_URL)
        notifier.notify(opened_alert())
        await asyncio.sleep(0)  # let the delivery start
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            await notifier.aclose(grace_seconds=0)

    assert notifier.pending == 0
    [cancelled] = _records(caplog, "alert.cancelled")
    assert _fields(cancelled) == {"cancelled": 1}


async def test_aclose_without_pending_deliveries_returns_at_once():
    async with httpx.AsyncClient() as client:
        await WebhookNotifier(client, WEBHOOK_URL).aclose()


async def test_null_notifier_discards_alerts(router: respx.MockRouter):
    NullNotifier().notify(opened_alert())

    assert not router.calls


# --- open_alert_notifier ---------------------------------------------------------------------


async def test_open_alert_notifier_is_a_null_notifier_without_a_url(settings: Settings):
    async with open_alert_notifier(settings) as notifier:
        assert isinstance(notifier, NullNotifier)


async def test_open_alert_notifier_posts_with_its_user_agent_and_drains_on_exit(
    router: respx.MockRouter, settings: Settings
):
    route = router.post(WEBHOOK_URL).mock(return_value=httpx.Response(200))
    configured = settings.model_copy(update={"alert_webhook_url": SecretStr(WEBHOOK_URL)})

    async with open_alert_notifier(configured) as notifier:
        assert isinstance(notifier, WebhookNotifier)
        notifier.notify(opened_alert())

    # Leaving the block waited for the delivery.
    assert route.call_count == 1
    assert route.calls.last.request.headers["user-agent"] == USER_AGENT


async def test_open_alert_notifier_never_follows_redirects(
    router: respx.MockRouter, settings: Settings, caplog: pytest.LogCaptureFixture
):
    router.post(WEBHOOK_URL).mock(
        return_value=httpx.Response(307, headers={"Location": "https://elsewhere.example.test/"})
    )
    configured = settings.model_copy(update={"alert_webhook_url": SecretStr(WEBHOOK_URL)})

    async with open_alert_notifier(configured) as notifier:
        assert isinstance(notifier, WebhookNotifier)
        with caplog.at_level(logging.WARNING, logger=LOGGER):
            assert await notifier.deliver(opened_alert()) is False

    [failed] = _records(caplog, "alert.failed")
    assert _fields(failed)["status_code"] == 307
