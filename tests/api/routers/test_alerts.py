"""Tests for the alert routes, ARCHITECTURE §10 rows 20, 21 and 25.

The 401 column of the rows is covered in ``tests/api/test_deps.py``. Outbound webhook calls go
to respx routes. The test alert only waits before a retry (429, 5xx, network errors), so
these tests answer 2xx or 4xx, which are never retried, and never wait in real time. Retries
and their backoff are covered with a fake sleep in ``tests/services``.
"""

import json
import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import timedelta

import httpx
import pytest
import respx
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from tests.api.conftest import assert_problem, running_client
from tests.conftest import FROZEN_START, FrozenClock

from pulseops.api.app import create_app
from pulseops.core.config import Settings
from pulseops.db.models import AlertDelivery, AlertOutbox, WorkerHeartbeat
from pulseops.domain.enums import AlertDeliveryStatus, AlertEvent, Severity

type SessionFactory = async_sessionmaker[AsyncSession]

DELIVERIES = "/api/v1/alerts/deliveries"
TEST_ALERT = "/api/v1/alerts/test"
STATUS = "/api/v1/alerts/status"
WEBHOOK_URL = "https://hooks.example.test/api/webhooks/123/secret-path-token"


def _delivery(minutes_ago: int, status: AlertDeliveryStatus) -> AlertDelivery:
    created_at = FROZEN_START - timedelta(minutes=minutes_ago)
    return AlertDelivery(
        id=uuid.uuid4(),
        event_type=AlertEvent.INCIDENT_OPENED,
        severity=Severity.CRITICAL,
        title="payments-api is down: timeout",
        monitor_name="payments-api",
        status=status,
        attempts=1 if status is AlertDeliveryStatus.DELIVERED else 3,
        http_status=204 if status is AlertDeliveryStatus.DELIVERED else 503,
        error_summary=None
        if status is AlertDeliveryStatus.DELIVERED
        else "HTTP 503 Service Unavailable",
        created_at=created_at,
        completed_at=created_at + timedelta(seconds=3),
    )


@pytest.fixture
async def seeded(session_factory: SessionFactory) -> list[str]:
    """Three deliveries, newest first: delivered 1 min ago, failed 2 min, delivered 3 min."""
    rows = [
        _delivery(1, AlertDeliveryStatus.DELIVERED),
        _delivery(2, AlertDeliveryStatus.FAILED),
        _delivery(3, AlertDeliveryStatus.DELIVERED),
    ]
    async with session_factory() as session, session.begin():
        session.add_all(rows)
    return [str(row.id) for row in rows]


@pytest.fixture
def webhook() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_mocked=True, assert_all_called=False) as mock:
        yield mock


@pytest.fixture
async def configured_client(
    settings: Settings, engine: AsyncEngine, frozen_clock: FrozenClock
) -> AsyncIterator[httpx.AsyncClient]:
    """A client for an app whose ``PULSEOPS_ALERT_WEBHOOK_URL`` is set."""
    configured = settings.model_copy(update={"alert_webhook_url": SecretStr(WEBHOOK_URL)})
    async with running_client(create_app(configured, clock=frozen_clock)) as client:
        yield client


# --- row 20: GET /alerts/deliveries ---------------------------------------------------------


async def test_list_returns_deliveries_newest_first(client: httpx.AsyncClient, seeded: list[str]):
    response = await client.get(DELIVERIES, params={"limit": 25})

    assert response.status_code == 200
    body = response.json()
    assert (body["total"], body["limit"], body["offset"]) == (3, 25, 0)
    assert [item["id"] for item in body["items"]] == seeded
    failed = body["items"][1]
    assert failed == {
        "id": seeded[1],
        "event_type": "incident.opened",
        "severity": "critical",
        "title": "payments-api is down: timeout",
        "monitor_id": None,
        "monitor_name": "payments-api",
        "status": "failed",
        "attempts": 3,
        "http_status": 503,
        "error_summary": "HTTP 503 Service Unavailable",
        "created_at": "2026-01-01T11:58:00Z",
        "completed_at": "2026-01-01T11:58:03Z",
    }


async def test_list_filters_by_status(client: httpx.AsyncClient, seeded: list[str]):
    response = await client.get(DELIVERIES, params={"status": "failed"})

    body = response.json()
    assert body["total"] == 1
    assert [item["id"] for item in body["items"]] == [seeded[1]]


async def test_list_defaults_to_an_empty_page(client: httpx.AsyncClient):
    response = await client.get(DELIVERIES)

    assert response.json() == {"items": [], "total": 0, "limit": 50, "offset": 0}


@pytest.mark.parametrize(
    "params", [{"status": "sent"}, {"limit": 0}, {"limit": 201}, {"offset": -1}]
)
async def test_list_with_an_invalid_query_returns_422(
    client: httpx.AsyncClient, params: dict[str, object]
):
    response = await client.get(DELIVERIES, params=params)

    assert_problem(response, 422, "validation_error")


# --- row 21: POST /alerts/test ---------------------------------------------------------------


async def test_test_alert_without_a_webhook_returns_409_webhook_not_configured(
    client: httpx.AsyncClient, webhook: respx.MockRouter
):
    response = await client.post(TEST_ALERT)

    body = assert_problem(response, 409, "webhook_not_configured")
    assert "PULSEOPS_ALERT_WEBHOOK_URL" in str(body["detail"])
    assert not webhook.calls
    assert (await client.get(DELIVERIES)).json()["total"] == 0


async def test_test_alert_is_delivered_recorded_and_returned(
    configured_client: httpx.AsyncClient, webhook: respx.MockRouter
):
    route = webhook.post(WEBHOOK_URL).mock(return_value=httpx.Response(204))

    response = await configured_client.post(TEST_ALERT)

    assert response.status_code == 201
    body = response.json()
    assert (body["event_type"], body["severity"], body["status"]) == (
        "alert.test",
        "info",
        "delivered",
    )
    assert (body["attempts"], body["http_status"], body["error_summary"]) == (1, 204, None)
    assert body["created_at"] == "2026-01-01T12:00:00Z"
    payload = json.loads(route.calls.last.request.content)
    assert payload["event"] == "alert.test"
    assert payload["allowed_mentions"] == {"parse": []}
    listed = (await configured_client.get(DELIVERIES)).json()
    assert [item["id"] for item in listed["items"]] == [body["id"]]


async def test_a_rejected_test_alert_is_recorded_as_failed_without_the_url(
    configured_client: httpx.AsyncClient, webhook: respx.MockRouter
):
    route = webhook.post(WEBHOOK_URL).mock(return_value=httpx.Response(404))

    response = await configured_client.post(TEST_ALERT)

    assert response.status_code == 201
    body = response.json()
    assert route.call_count == 1  # a 404 is not retried
    assert (body["status"], body["attempts"], body["http_status"]) == ("failed", 1, 404)
    assert body["error_summary"] == "HTTP 404 Not Found"
    assert "secret-path-token" not in response.text
    assert "hooks.example.test" not in response.text


# --- row 25: whether alerts can go out ----------------------------------------------------------


async def _heartbeat(
    session_factory: SessionFactory, *, seconds_ago: int, webhook: bool | None
) -> None:
    async with session_factory() as session, session.begin():
        session.add(
            WorkerHeartbeat(
                id=1,
                last_seen_at=FROZEN_START - timedelta(seconds=seconds_ago),
                alert_webhook_configured=webhook,
            )
        )


def _waiting(minutes_ago: int, error: str | None = None) -> AlertOutbox:
    created_at = FROZEN_START - timedelta(minutes=minutes_ago)
    return AlertOutbox(
        event_type=AlertEvent.INCIDENT_OPENED,
        severity=Severity.CRITICAL,
        title="payments-api is down: timeout",
        payload={},
        attempts=1 if error else 0,
        last_error=error,
        next_attempt_at=FROZEN_START,
        created_at=created_at,
    )


async def test_status_before_any_worker_reported(client: httpx.AsyncClient):
    response = await client.get(STATUS)

    assert response.status_code == 200
    assert response.json() == {
        "worker": "never",
        "worker_webhook_configured": None,
        "api_webhook_configured": False,
        "pending": 0,
        "oldest_pending_at": None,
        "last_error": None,
    }


@pytest.mark.parametrize(
    ("seconds_ago", "webhook", "worker"),
    [(10, True, "ok"), (10, False, "ok"), (10, None, "ok"), (120, True, "stale")],
)
async def test_status_repeats_what_the_worker_reported(
    client: httpx.AsyncClient,
    session_factory: SessionFactory,
    seconds_ago: int,
    webhook: bool | None,
    worker: str,
):
    await _heartbeat(session_factory, seconds_ago=seconds_ago, webhook=webhook)

    body = (await client.get(STATUS)).json()

    assert (body["worker"], body["worker_webhook_configured"]) == (worker, webhook)
    assert body["api_webhook_configured"] is False


async def test_status_tells_the_apis_webhook_from_the_workers(
    configured_client: httpx.AsyncClient, session_factory: SessionFactory
):
    await _heartbeat(session_factory, seconds_ago=10, webhook=False)

    response = await configured_client.get(STATUS)

    body = response.json()
    assert (body["worker_webhook_configured"], body["api_webhook_configured"]) == (False, True)
    assert "secret-path-token" not in response.text


async def test_status_counts_the_waiting_alerts_with_the_oldest_and_its_error(
    client: httpx.AsyncClient, session_factory: SessionFactory
):
    async with session_factory() as session, session.begin():
        session.add_all(
            [
                _waiting(4),
                _waiting(3, "HTTP 503 Service Unavailable"),
                _waiting(1, "ReadTimeout: no answer in time"),
            ]
        )

    body = (await client.get(STATUS)).json()

    assert body["pending"] == 3
    assert body["oldest_pending_at"] == "2026-01-01T11:56:00Z"
    assert body["last_error"] == "HTTP 503 Service Unavailable"
