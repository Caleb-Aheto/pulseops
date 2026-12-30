"""Anonymous status data, ``GET /api/v1/public/status`` (ARCHITECTURE §10 row 23, §10.3, ADR-14)."""

from datetime import timedelta

import httpx
import pytest
from fastapi import FastAPI
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from tests.api.conftest import TOKEN, assert_problem, bearer, running_client, with_token
from tests.conftest import FROZEN_START, FrozenClock

from pulseops.api.app import create_app
from pulseops.core.config import Settings
from pulseops.db.models import AlertDelivery, AuditReport, Incident, Monitor, ProbeRun
from pulseops.domain.enums import (
    AlertDeliveryStatus,
    AlertEvent,
    AuditStatus,
    IncidentStatus,
    LogFormat,
    MonitorStatus,
    ProbeOutcome,
    ProbeTrigger,
    Severity,
    TlsAlertLevel,
)

type SessionFactory = async_sessionmaker[AsyncSession]

PATH = "/api/v1/public/status"
NOW = FROZEN_START
WEBHOOK = "https://hooks.example.test/services/T000/B000/webhook-secret-path"
SECRET_URL = "https://db-admin.internal.example.test/health?api_key=query-secret-123"


async def seed_everything(session_factory: SessionFactory) -> None:
    """A down monitor with a secret URL, failing runs, an incident, an audit and deliveries."""
    async with session_factory() as session, session.begin():
        monitor = Monitor(
            name="db-admin",
            url=SECRET_URL,
            keyword="keyword-secret",
            status=MonitorStatus.DOWN,
            tls_expires_at=NOW + timedelta(days=3),
            tls_alert_level=TlsAlertLevel.CRITICAL,
            created_at=NOW - timedelta(days=9),
            updated_at=NOW - timedelta(days=9),
        )
        paused = Monitor(
            name="hidden-paused-monitor",
            url="https://paused.example.test/",
            enabled=False,
            created_at=NOW,
            updated_at=NOW,
        )
        session.add_all([monitor, paused])
        await session.flush()
        for minutes in range(1, 4):
            started = NOW - timedelta(minutes=minutes)
            session.add(
                ProbeRun(
                    monitor_id=monitor.id,
                    trigger=ProbeTrigger.SCHEDULED,
                    started_at=started,
                    finished_at=started + timedelta(milliseconds=987),
                    duration_ms=987,
                    outcome=ProbeOutcome.FAILURE,
                    status_code=418,
                    error_type="UnexpectedStatus",
                    error_message=f"unexpected status 418 from {SECRET_URL}",
                )
            )
        session.add(
            Incident(
                monitor_id=monitor.id,
                status=IncidentStatus.OPEN,
                title="db-admin is down: UnexpectedStatus",
                opened_at=NOW - timedelta(minutes=3),
                last_error=f"unexpected status 418 from {SECRET_URL}",
                failed_probe_count=3,
            )
        )
        session.add(
            AuditReport(
                source_name="secret-access.log",
                source_sha256="f" * 64,
                source_bytes=10,
                log_format=LogFormat.JSONL,
                status=AuditStatus.COMPLETED,
                max_severity=Severity.CRITICAL,
                findings=[{"rule_id": "AUD001", "evidence": {"ip": "203.0.113.7"}}],
                created_at=NOW,
            )
        )
        session.add(
            AlertDelivery(
                event_type=AlertEvent.INCIDENT_OPENED,
                severity=Severity.CRITICAL,
                title="delivery-title-secret",
                monitor_id=monitor.id,
                monitor_name="db-admin",
                status=AlertDeliveryStatus.FAILED,
                attempts=3,
                http_status=502,
                error_summary="HTTP 502 Bad Gateway",
                created_at=NOW,
                completed_at=NOW,
            )
        )


async def test_the_public_status_answers_without_a_token_when_one_is_configured(
    settings: Settings, engine: AsyncEngine, frozen_clock: FrozenClock
):
    app = create_app(with_token(settings), clock=frozen_clock)

    async with running_client(app) as client:
        anonymous = await client.get(PATH)
        wrong_token = await client.get(PATH, headers=bearer("not-the-token"))
        private = await client.get("/api/v1/monitors")

    assert anonymous.status_code == 200
    # A stray Authorization header is ignored, never checked: the route is anonymous.
    assert wrong_token.status_code == 200
    assert_problem(private, 401, "unauthorized")


async def test_the_public_status_returns_exactly_the_documented_fields(
    client: httpx.AsyncClient, session_factory: SessionFactory
):
    await seed_everything(session_factory)

    response = await client.get(PATH)

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/json"
    assert response.headers["cache-control"] == "max-age=15"
    body = response.json()
    assert body == {
        "status": "major_outage",
        "stale": True,
        "generated_at": "2026-01-01T12:00:00Z",
        "monitors": [
            {
                "name": "db-admin",
                "status": "down",
                "overdue": True,
                "uptime_24h": 0.0,
                "uptime_7d": 0.0,
                "checks": [
                    {"status": "down", "checked_at": "2026-01-01T11:57:00Z"},
                    {"status": "down", "checked_at": "2026-01-01T11:58:00Z"},
                    {"status": "down", "checked_at": "2026-01-01T11:59:00Z"},
                ],
            }
        ],
        "incidents": [
            {
                "monitor_name": "db-admin",
                "status": "open",
                "opened_at": "2026-01-01T11:57:00Z",
                "title": "db-admin is down",
            }
        ],
    }


async def test_the_public_status_leaks_no_url_token_error_audit_or_delivery(
    settings: Settings,
    engine: AsyncEngine,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
):
    configured = with_token(settings).model_copy(update={"alert_webhook_url": SecretStr(WEBHOOK)})
    await seed_everything(session_factory)

    async with running_client(create_app(configured, clock=frozen_clock)) as client:
        response = await client.get(PATH)

    text = response.text
    for leak in (
        SECRET_URL,
        "db-admin.internal",
        "query-secret-123",
        "http",  # no URL of any kind: monitor, webhook or problem type
        "keyword-secret",
        "UnexpectedStatus",
        "unexpected status",
        "418",
        "987",
        "tls",
        "secret-access.log",
        "203.0.113.7",
        "AUD001",
        "delivery-title-secret",
        "502",
        "Bad Gateway",
        WEBHOOK,
        "webhook-secret-path",
        TOKEN,
        "hidden-paused-monitor",
    ):
        assert leak not in text, leak


async def test_the_public_status_is_in_the_openapi_without_a_security_scheme(app: FastAPI):
    operation = app.openapi()["paths"][PATH]["get"]

    assert "security" not in operation
    schema = operation["responses"]["200"]["content"]["application/json"]["schema"]
    assert schema == {"$ref": "#/components/schemas/PublicStatusRead"}
    components = app.openapi()["components"]["schemas"]
    assert set(components["PublicStatusRead"]["properties"]) == {
        "status",
        "stale",
        "generated_at",
        "monitors",
        "incidents",
    }
    assert set(components["PublicMonitor"]["properties"]) == {
        "name",
        "status",
        "overdue",
        "uptime_24h",
        "uptime_7d",
        "checks",
    }
    assert set(components["PublicCheck"]["properties"]) == {"status", "checked_at"}
    assert set(components["PublicIncident"]["properties"]) == {
        "monitor_name",
        "status",
        "opened_at",
        "title",
    }


async def test_disabling_the_public_status_hides_both_routes(
    settings: Settings, engine: AsyncEngine, frozen_clock: FrozenClock
):
    app = create_app(
        settings.model_copy(update={"public_status_enabled": False}), clock=frozen_clock
    )

    async with running_client(app) as client:
        data = await client.get(PATH)
        page = await client.get("/status")
        dashboard = await client.get("/dashboard")

    body = assert_problem(data, 404, "status_page_not_found")
    assert body["detail"] == "The public status page is disabled."
    assert_problem(page, 404, "status_page_not_found")
    assert dashboard.status_code == 200


def test_the_public_status_is_enabled_by_default_and_read_from_the_environment(
    monkeypatch: pytest.MonkeyPatch,
):
    assert Settings(_env_file=None).public_status_enabled is True
    monkeypatch.setenv("PULSEOPS_PUBLIC_STATUS_ENABLED", "false")
    assert Settings(_env_file=None).public_status_enabled is False
