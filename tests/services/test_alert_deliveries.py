"""``AlertDeliveryService`` on a real database (ARCHITECTURE §8.6, ADR-13, issue #50).

Outbound requests go to respx routes (``assert_all_mocked=True``); retry waits use a fake sleep,
so no test waits in real time.
"""

import json
import logging
import uuid
from collections.abc import Iterator
from datetime import timedelta

import httpx
import pytest
import respx
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from tests.conftest import FROZEN_START, FrozenClock

from pulseops.core.config import Settings
from pulseops.core.errors import ConflictError, DomainValidationError
from pulseops.db.models import Monitor
from pulseops.domain.enums import AlertDeliveryStatus, AlertEvent, Severity
from pulseops.services.alert_deliveries import AlertDeliveryService
from pulseops.services.alerts import DeliveryOutcome

WEBHOOK_URL = "https://hooks.example.test/services/T000/B000/secret-path-token"

type SessionFactory = async_sessionmaker[AsyncSession]


class FakeSleep:
    """Records each retry delay and returns at once."""

    def __init__(self) -> None:
        self.delays: list[float] = []

    async def __call__(self, seconds: float) -> None:
        self.delays.append(seconds)


@pytest.fixture
def sleeps() -> FakeSleep:
    return FakeSleep()


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_mocked=True, assert_all_called=False) as mock:
        yield mock


@pytest.fixture
def configured(settings: Settings) -> Settings:
    return settings.model_copy(update={"alert_webhook_url": SecretStr(WEBHOOK_URL)})


def _service(
    session_factory: SessionFactory,
    clock: FrozenClock,
    settings: Settings,
    sleeps: FakeSleep | None = None,
) -> AlertDeliveryService:
    if sleeps is None:
        return AlertDeliveryService(session_factory, clock, settings)
    return AlertDeliveryService(session_factory, clock, settings, sleep=sleeps)


def _outcome(
    *,
    minutes_ago: int = 0,
    status: AlertDeliveryStatus = AlertDeliveryStatus.DELIVERED,
    monitor_id: uuid.UUID | None = None,
    monitor_name: str | None = None,
) -> DeliveryOutcome:
    created_at = FROZEN_START - timedelta(minutes=minutes_ago)
    failed = status is AlertDeliveryStatus.FAILED
    return DeliveryOutcome(
        id=uuid.uuid4(),
        event_type=AlertEvent.INCIDENT_OPENED,
        severity=Severity.CRITICAL,
        title="payments-api is down: status_mismatch",
        monitor_id=monitor_id,
        monitor_name=monitor_name,
        status=status,
        attempts=3 if failed else 1,
        http_status=503 if failed else 204,
        error_summary="HTTP 503 Service Unavailable" if failed else None,
        created_at=created_at,
        completed_at=created_at + timedelta(seconds=3),
    )


async def _monitor(session_factory: SessionFactory) -> Monitor:
    async with session_factory() as session, session.begin():
        monitor = Monitor(name="payments-api", url="https://payments.example.test/health")
        session.add(monitor)
    return monitor


async def test_record_and_list_newest_first(
    session_factory: SessionFactory, frozen_clock: FrozenClock, settings: Settings
):
    service = _service(session_factory, frozen_clock, settings)
    monitor = await _monitor(session_factory)
    older = _outcome(minutes_ago=10, monitor_id=monitor.id, monitor_name=monitor.name)
    newer = _outcome(minutes_ago=1, status=AlertDeliveryStatus.FAILED)
    for outcome in (older, newer):
        await service.record(outcome)

    page = await service.list()

    assert [item.id for item in page.items] == [newer.id, older.id]
    assert (page.total, page.limit, page.offset) == (2, 50, 0)
    first = page.items[0]
    assert first.status is AlertDeliveryStatus.FAILED
    assert (first.attempts, first.http_status, first.error_summary) == (
        3,
        503,
        "HTTP 503 Service Unavailable",
    )
    assert page.items[1].monitor_id == monitor.id
    assert page.items[1].created_at == FROZEN_START - timedelta(minutes=10)


async def test_list_filters_by_status_and_pages(
    session_factory: SessionFactory, frozen_clock: FrozenClock, settings: Settings
):
    service = _service(session_factory, frozen_clock, settings)
    for minutes in range(5):
        failed = minutes % 2 == 0
        await service.record(
            _outcome(
                minutes_ago=minutes,
                status=AlertDeliveryStatus.FAILED if failed else AlertDeliveryStatus.DELIVERED,
            )
        )

    failed = await service.list(status=AlertDeliveryStatus.FAILED)
    second_page = await service.list(limit=2, offset=2)

    assert failed.total == 3
    assert {item.status for item in failed.items} == {AlertDeliveryStatus.FAILED}
    assert (second_page.total, len(second_page.items)) == (5, 2)


@pytest.mark.parametrize(("limit", "offset"), [(0, 0), (201, 0), (10, -1)])
async def test_list_rejects_an_out_of_range_page(
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    settings: Settings,
    limit: int,
    offset: int,
):
    with pytest.raises(DomainValidationError):
        await _service(session_factory, frozen_clock, settings).list(limit=limit, offset=offset)


async def test_a_monitor_deleted_before_recording_is_stored_by_name_only(
    session_factory: SessionFactory, frozen_clock: FrozenClock, settings: Settings
):
    service = _service(session_factory, frozen_clock, settings)

    await service.record(_outcome(monitor_id=uuid.uuid4(), monitor_name="gone-api"))

    [item] = (await service.list()).items
    assert (item.monitor_id, item.monitor_name) == (None, "gone-api")


async def test_deleting_a_monitor_keeps_its_delivery_history(
    session_factory: SessionFactory, frozen_clock: FrozenClock, settings: Settings
):
    service = _service(session_factory, frozen_clock, settings)
    monitor = await _monitor(session_factory)
    await service.record(_outcome(monitor_id=monitor.id, monitor_name=monitor.name))

    async with session_factory() as session, session.begin():
        await session.delete(await session.get(Monitor, monitor.id))

    [item] = (await service.list()).items
    assert (item.monitor_id, item.monitor_name) == (None, "payments-api")


async def test_send_test_without_a_webhook_is_a_conflict_and_sends_nothing(
    router: respx.MockRouter,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    settings: Settings,
):
    service = _service(session_factory, frozen_clock, settings)

    with pytest.raises(ConflictError) as excinfo:
        await service.send_test()

    assert excinfo.value.code == "webhook_not_configured"
    assert "PULSEOPS_ALERT_WEBHOOK_URL" in excinfo.value.detail
    assert not router.calls
    assert (await service.list()).total == 0


async def test_send_test_delivers_records_and_returns_the_test_alert(
    router: respx.MockRouter,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    configured: Settings,
    caplog: pytest.LogCaptureFixture,
):
    route = router.post(WEBHOOK_URL).mock(return_value=httpx.Response(204))
    service = _service(session_factory, frozen_clock, configured)

    with caplog.at_level(logging.INFO):
        delivery = await service.send_test()

    payload = json.loads(route.calls.last.request.content)
    assert payload["event"] == "alert.test"
    assert payload["allowed_mentions"] == {"parse": []}
    assert delivery.event_type is AlertEvent.TEST
    assert delivery.severity is Severity.INFO
    assert delivery.status is AlertDeliveryStatus.DELIVERED
    assert (delivery.attempts, delivery.http_status, delivery.monitor_id) == (1, 204, None)
    [stored] = (await service.list()).items
    assert stored == delivery
    # httpx logs its own request line; the app's log formatter masks the URL there (§15).
    ours = [
        r.getMessage() + repr(r.__dict__) for r in caplog.records if r.name.startswith("pulseops")
    ]
    assert ours
    assert not any("secret-path-token" in text for text in ours)


async def test_send_test_retries_a_transient_failure_through_the_same_pipeline(
    router: respx.MockRouter,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    configured: Settings,
    sleeps: FakeSleep,
):
    route = router.post(WEBHOOK_URL).mock(return_value=httpx.Response(503))
    service = _service(session_factory, frozen_clock, configured, sleeps)

    delivery = await service.send_test()

    assert route.call_count == 3
    assert sleeps.delays == [1.0, 2.0]
    assert delivery.status is AlertDeliveryStatus.FAILED
    assert (delivery.attempts, delivery.http_status) == (3, 503)
    assert delivery.error_summary == "HTTP 503 Service Unavailable"
    assert "secret-path-token" not in delivery.model_dump_json()
    assert (await service.list(status=AlertDeliveryStatus.FAILED)).total == 1
