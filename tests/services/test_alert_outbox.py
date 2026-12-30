"""The durable alert outbox (ARCHITECTURE §8.6, ADR-18) on a real database.

Webhooks are respx routes (``assert_all_mocked=True``) and time is the frozen clock, so no test
waits. "A crash" is a claim whose sender never writes a result.
"""

import asyncio
import json
import logging
import uuid
from collections.abc import AsyncIterator, Iterator, Sequence
from datetime import datetime, timedelta

import httpx
import pytest
import respx
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from tests.conftest import FROZEN_START, FrozenClock

from pulseops.core.config import Settings
from pulseops.core.errors import DatabaseUnavailableError
from pulseops.db.models import AlertDelivery, AlertOutbox, Monitor
from pulseops.domain.enums import AlertDeliveryStatus, AlertEvent, Severity
from pulseops.repositories.alert_outbox import AlertOutboxRepository
from pulseops.services import alert_outbox
from pulseops.services.alert_outbox import (
    CLAIM_LEASE,
    DISPATCH_BATCH,
    OUTBOX_MAX_ATTEMPTS,
    AlertOutboxService,
    open_alert_outbox,
    outbox_retry_delay,
)
from pulseops.services.alerts import (
    ALERT_TIMEOUT_SECONDS,
    Alert,
    AlertMonitor,
    Attempt,
    open_webhook_sender,
)

WEBHOOK_URL = "https://hooks.example.test/services/T000/B000/secret-path-token"
EDGE = AlertMonitor(uuid.UUID(int=1), "edge", "https://edge.example.test/health")
CORE = AlertMonitor(uuid.UUID(int=2), "core", "https://core.example.test/health")

type SessionFactory = async_sessionmaker[AsyncSession]


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_mocked=True, assert_all_called=False) as mock:
        yield mock


@pytest.fixture
def webhook(router: respx.MockRouter) -> respx.Route:
    return router.post(WEBHOOK_URL).mock(return_value=httpx.Response(204))


@pytest.fixture
async def outbox(
    session_factory: SessionFactory, frozen_clock: FrozenClock
) -> AsyncIterator[AlertOutboxService]:
    async with open_webhook_sender(WEBHOOK_URL, clock=frozen_clock) as sender:
        yield AlertOutboxService(session_factory, frozen_clock, sender)


def _alert(title: str = "edge is down", monitor: AlertMonitor | None = EDGE) -> Alert:
    return Alert(
        AlertEvent.INCIDENT_OPENED, title, Severity.CRITICAL, "3 failures", FROZEN_START, monitor
    )


async def _enqueue(
    outbox: AlertOutboxService, session_factory: SessionFactory, *alerts: Alert
) -> None:
    for alert in alerts:
        async with session_factory() as session, session.begin():
            await outbox.enqueue(session, alert)


async def _waiting(session_factory: SessionFactory) -> Sequence[AlertOutbox]:
    async with session_factory() as session:
        statement = select(AlertOutbox).order_by(AlertOutbox.created_at, AlertOutbox.id)
        return (await session.execute(statement)).scalars().all()


async def _history(session_factory: SessionFactory) -> Sequence[AlertDelivery]:
    async with session_factory() as session:
        return (await session.execute(select(AlertDelivery))).scalars().all()


async def _claim(session_factory: SessionFactory, now: datetime) -> AlertOutbox | None:
    async with session_factory() as session, session.begin():
        return await AlertOutboxRepository(session).claim_due(now, lease_until=now + CLAIM_LEASE)


def _sent(route: respx.Route, field: str = "title") -> list[str]:
    return [json.loads(call.request.content)[field] for call in route.calls]


def _fields(caplog: pytest.LogCaptureFixture, event: str) -> list[dict[str, object]]:
    return [r.pulseops_fields for r in caplog.records if getattr(r, "event", None) == event]


# --- queueing ----------------------------------------------------------------------------------


async def test_a_rolled_back_transaction_leaves_no_alert(
    outbox: AlertOutboxService, session_factory: SessionFactory
):
    async with session_factory() as session:
        await outbox.enqueue(session, _alert())
        await session.rollback()

    assert await _waiting(session_factory) == []


async def test_without_a_webhook_url_there_is_no_outbox_to_grow(
    settings: Settings, session_factory: SessionFactory, frozen_clock: FrozenClock
):
    async with open_alert_outbox(settings, session_factory, frozen_clock) as outbox:
        assert outbox is None


async def test_alerts_wait_while_the_url_is_removed_and_go_out_when_it_is_back(
    outbox: AlertOutboxService,
    settings: Settings,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    webhook: respx.Route,
):
    await _enqueue(outbox, session_factory, _alert())
    async with open_alert_outbox(settings, session_factory, frozen_clock) as removed:
        assert removed is None
    assert len(await _waiting(session_factory)) == 1

    frozen_clock.advance(86400)
    configured = settings.model_copy(update={"alert_webhook_url": SecretStr(WEBHOOK_URL)})
    async with open_alert_outbox(configured, session_factory, frozen_clock) as restored:
        assert restored is not None
        assert await restored.dispatch_due() == 1

    assert webhook.call_count == 1
    assert await _waiting(session_factory) == []


# --- delivery ----------------------------------------------------------------------------------


async def test_a_sent_alert_moves_to_the_history_under_the_same_id(
    outbox: AlertOutboxService,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    webhook: respx.Route,
):
    async with session_factory() as session, session.begin():
        session.add(Monitor(id=EDGE.id, name=EDGE.name, url=EDGE.url))
    await _enqueue(outbox, session_factory, _alert())
    [row] = await _waiting(session_factory)
    sent_at = frozen_clock.advance(4)

    assert await outbox.dispatch_due() == 1

    assert await _waiting(session_factory) == []
    [delivery] = await _history(session_factory)
    assert _sent(webhook, "id") == [str(row.id)] == [str(delivery.id)]
    assert (delivery.status, delivery.attempts) == (AlertDeliveryStatus.DELIVERED, 1)
    assert (delivery.http_status, delivery.error_summary) == (204, None)
    assert (delivery.monitor_id, delivery.monitor_name) == (EDGE.id, "edge")
    # From the moment it was raised, so the time spent waiting shows.
    assert (delivery.created_at, delivery.completed_at) == (FROZEN_START, sent_at)


async def test_an_alert_outlives_its_deleted_monitor(
    outbox: AlertOutboxService, session_factory: SessionFactory, webhook: respx.Route
):
    await _enqueue(outbox, session_factory, _alert())  # EDGE is not in the database

    await outbox.dispatch_due()

    [delivery] = await _history(session_factory)
    assert (delivery.monitor_id, delivery.monitor_name) == (None, "edge")


async def test_a_burst_beyond_one_batch_is_sent_completely_in_two_runs(
    outbox: AlertOutboxService, session_factory: SessionFactory, webhook: respx.Route
):
    async with session_factory() as session, session.begin():
        for number in range(DISPATCH_BATCH + 5):
            await outbox.enqueue(session, _alert(f"alert {number}", None))

    assert [await outbox.dispatch_due() for _ in range(3)] == [DISPATCH_BATCH, 5, 0]

    assert len(set(_sent(webhook))) == webhook.call_count == DISPATCH_BATCH + 5
    assert await _waiting(session_factory) == []


async def test_stopping_ends_a_dispatch_after_the_current_alert(
    outbox: AlertOutboxService, session_factory: SessionFactory, webhook: respx.Route
):
    await _enqueue(outbox, session_factory, _alert("one", None), _alert("two", None))

    def stop_and_accept(request: httpx.Request) -> httpx.Response:
        outbox.stop()
        return httpx.Response(204)

    webhook.mock(side_effect=stop_and_accept)

    assert await outbox.dispatch_due() == 1
    assert await outbox.dispatch_due() == 0

    assert len(await _history(session_factory)) == 1
    [waiting] = await _waiting(session_factory)
    assert waiting.attempts == 0


async def test_no_transaction_is_open_while_the_webhook_answers(
    outbox: AlertOutboxService, session_factory: SessionFactory, webhook: respx.Route
):
    await _enqueue(outbox, session_factory, _alert("first"))

    async def write_meanwhile(request: httpx.Request) -> httpx.Response:
        # On SQLite this would wait for the lock and fail if the dispatcher held it.
        if webhook.call_count == 0:
            await _enqueue(outbox, session_factory, _alert("second", CORE))
        return httpx.Response(204)

    webhook.mock(side_effect=write_meanwhile)

    assert await outbox.dispatch_due() == 2
    assert _sent(webhook) == ["first", "second"]


# --- retries -----------------------------------------------------------------------------------


def test_the_backoff_triples_up_to_an_hour_and_spans_hours():
    delays = [outbox_retry_delay(attempt) for attempt in range(1, OUTBOX_MAX_ATTEMPTS)]

    assert delays == [5, 15, 45, 135, 405, 1215, 3600, 3600, 3600]
    assert timedelta(hours=3) < timedelta(seconds=sum(delays)) < timedelta(hours=4)


async def test_a_transient_failure_waits_in_the_outbox_with_its_reason(
    outbox: AlertOutboxService,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    webhook: respx.Route,
    caplog: pytest.LogCaptureFixture,
):
    webhook.mock(side_effect=[httpx.Response(503), httpx.Response(204)])
    await _enqueue(outbox, session_factory, _alert())

    with caplog.at_level(logging.INFO, logger="pulseops"):
        assert await outbox.dispatch_due() == 1

    [row] = await _waiting(session_factory)
    assert (row.attempts, row.last_http_status) == (1, 503)
    assert row.last_error == "HTTP 503 Service Unavailable"
    assert row.next_attempt_at == FROZEN_START + timedelta(seconds=5)
    assert await _history(session_factory) == []
    assert _fields(caplog, "alert.retrying") == [
        {
            "alert_event": "incident.opened",
            "host": "hooks.example.test",
            "attempt": 1,
            "delay_seconds": 5.0,
            "status_code": 503,
        }
    ]

    frozen_clock.advance(4)
    assert await outbox.dispatch_due() == 0  # not due yet
    frozen_clock.advance(1)
    assert await outbox.dispatch_due() == 1
    [delivery] = await _history(session_factory)
    assert (delivery.status, delivery.attempts) == (AlertDeliveryStatus.DELIVERED, 2)
    assert _sent(webhook, "id") == [str(row.id)] * 2


async def test_an_alert_is_given_up_after_the_last_attempt(
    outbox: AlertOutboxService,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    webhook: respx.Route,
):
    webhook.mock(side_effect=httpx.ConnectError(f"refused by {WEBHOOK_URL}"))
    await _enqueue(outbox, session_factory, _alert())

    for _ in range(OUTBOX_MAX_ATTEMPTS + 2):
        await outbox.dispatch_due()
        frozen_clock.advance(3600)

    assert webhook.call_count == OUTBOX_MAX_ATTEMPTS
    assert await _waiting(session_factory) == []
    [delivery] = await _history(session_factory)
    assert (delivery.status, delivery.attempts) == (AlertDeliveryStatus.FAILED, 10)
    assert delivery.error_summary == "ConnectError: network error"


async def test_a_permanent_refusal_is_not_retried(
    outbox: AlertOutboxService, session_factory: SessionFactory, webhook: respx.Route
):
    webhook.mock(return_value=httpx.Response(404))
    await _enqueue(outbox, session_factory, _alert())

    await outbox.dispatch_due()

    assert await _waiting(session_factory) == []
    [delivery] = await _history(session_factory)
    assert (delivery.status, delivery.attempts) == (AlertDeliveryStatus.FAILED, 1)
    assert delivery.http_status == 404


# --- Retry-After -------------------------------------------------------------------------------


@pytest.mark.parametrize("header", ["120", "Thu, 01 Jan 2026 12:02:00 GMT"])
async def test_retry_after_holds_back_every_alert_but_never_pulls_one_forward(
    outbox: AlertOutboxService,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    webhook: respx.Route,
    header: str,
):
    webhook.mock(return_value=httpx.Response(429, headers={"Retry-After": header}))
    await _enqueue(outbox, session_factory, _alert("a", EDGE), _alert("b", CORE), _alert("c", None))
    later = FROZEN_START + timedelta(minutes=45)
    async with session_factory() as session, session.begin():
        rows = {row.title: row for row in (await session.execute(select(AlertOutbox))).scalars()}
        rows["c"].next_attempt_at = later  # backing off for longer already

    assert await outbox.dispatch_due() == 1  # the run ends at the first 429

    until = FROZEN_START + timedelta(seconds=120)
    due = {row.title: row.next_attempt_at for row in await _waiting(session_factory)}
    assert due == {"a": until, "b": until, "c": later}
    frozen_clock.advance(119)
    assert await outbox.dispatch_due() == 0


async def test_a_retry_after_shorter_than_the_backoff_does_not_shorten_it(
    outbox: AlertOutboxService, session_factory: SessionFactory, webhook: respx.Route
):
    webhook.mock(return_value=httpx.Response(503, headers={"Retry-After": "1"}))
    await _enqueue(outbox, session_factory, _alert())

    await outbox.dispatch_due()

    [row] = await _waiting(session_factory)
    assert row.next_attempt_at == FROZEN_START + timedelta(seconds=5)


async def test_a_429_without_retry_after_still_ends_the_run(
    outbox: AlertOutboxService, session_factory: SessionFactory, webhook: respx.Route
):
    webhook.mock(return_value=httpx.Response(429))
    await _enqueue(outbox, session_factory, _alert("a", EDGE), _alert("b", CORE))

    assert await outbox.dispatch_due() == 1
    assert webhook.call_count == 1


async def test_the_last_attempt_still_passes_its_retry_after_on_to_the_queue(
    outbox: AlertOutboxService,
    session_factory: SessionFactory,
    webhook: respx.Route,
):
    webhook.mock(return_value=httpx.Response(429, headers={"Retry-After": "60"}))
    await _enqueue(outbox, session_factory, _alert("last", EDGE), _alert("next", CORE))
    async with session_factory() as session, session.begin():
        rows = {row.title: row for row in (await session.execute(select(AlertOutbox))).scalars()}
        rows["last"].attempts = OUTBOX_MAX_ATTEMPTS - 1
        rows["last"].next_attempt_at = FROZEN_START - timedelta(seconds=1)  # goes first

    assert await outbox.dispatch_due() == 1

    [delivery] = await _history(session_factory)
    assert (delivery.title, delivery.status) == ("last", AlertDeliveryStatus.FAILED)
    [row] = await _waiting(session_factory)
    assert row.next_attempt_at == FROZEN_START + timedelta(seconds=60)


# --- order -------------------------------------------------------------------------------------


async def test_one_monitors_alerts_keep_their_order_and_do_not_hold_up_others(
    outbox: AlertOutboxService,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    webhook: respx.Route,
):
    def refuse_the_first(request: httpx.Request) -> httpx.Response:
        refused = json.loads(request.content)["title"] == "down" and webhook.call_count == 0
        return httpx.Response(500 if refused else 204)

    webhook.mock(side_effect=refuse_the_first)
    for title, monitor in (("down", EDGE), ("up", EDGE), ("core is down", CORE)):
        await _enqueue(outbox, session_factory, _alert(title, monitor))
        frozen_clock.advance(1)

    await outbox.dispatch_due()
    assert _sent(webhook) == ["down", "core is down"]  # "up" waits for "down"

    frozen_clock.advance(5)
    await outbox.dispatch_due()
    assert _sent(webhook) == ["down", "core is down", "down", "up"]


async def test_alerts_raised_at_the_same_instant_are_ordered_by_id_and_never_deadlock(
    outbox: AlertOutboxService, session_factory: SessionFactory
):
    await _enqueue(outbox, session_factory, *(_alert(str(number)) for number in range(3)))
    expected = [row.id for row in await _waiting(session_factory)]  # by created_at, then id

    first = await _claim(session_factory, FROZEN_START)
    assert first is not None
    assert first.id == expected[0]
    # The others wait for the claimed one, although they are due.
    assert await _claim(session_factory, FROZEN_START) is None


async def test_alerts_without_a_monitor_do_not_wait_for_each_other(
    outbox: AlertOutboxService, session_factory: SessionFactory
):
    await _enqueue(outbox, session_factory, _alert("a", None), _alert("b", None))

    claims = [await _claim(session_factory, FROZEN_START) for _ in range(3)]

    assert {claim.title for claim in claims if claim is not None} == {"a", "b"}
    assert claims[2] is None


# --- claims: crashes and concurrent senders ------------------------------------------------------


def test_a_claim_outlasts_the_slowest_attempt_and_the_writes_around_it():
    # 5 s for the claim's own commit, the attempt's deadline, 5 s for the result's commit.
    sqlite_lock_wait = 5
    assert CLAIM_LEASE.total_seconds() == 30
    assert CLAIM_LEASE.total_seconds() > ALERT_TIMEOUT_SECONDS + 2 * sqlite_lock_wait


async def test_an_alert_whose_sender_died_is_sent_again_after_the_lease_with_the_same_id(
    outbox: AlertOutboxService,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    webhook: respx.Route,
):
    await _enqueue(outbox, session_factory, _alert())
    lost = await _claim(session_factory, FROZEN_START)
    assert lost is not None

    frozen_clock.advance(29)
    assert await outbox.dispatch_due() == 0
    frozen_clock.advance(1)
    assert await outbox.dispatch_due() == 1

    assert _sent(webhook, "id") == [str(lost.id)]
    [delivery] = await _history(session_factory)
    assert delivery.attempts == 2


async def test_two_dispatchers_send_each_alert_once(
    outbox: AlertOutboxService,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    webhook: respx.Route,
):
    await _enqueue(outbox, session_factory, *(_alert(str(n), None) for n in range(12)))
    async with open_webhook_sender(WEBHOOK_URL, clock=frozen_clock) as sender:
        other = AlertOutboxService(session_factory, frozen_clock, sender)
        await asyncio.gather(outbox.dispatch_due(), other.dispatch_due())
        # A lost race ends that run early; the next one takes whatever is left.
        await outbox.dispatch_due()

    assert sorted(_sent(webhook), key=int) == [str(n) for n in range(12)]
    assert await _waiting(session_factory) == []
    assert len(await _history(session_factory)) == 12


@pytest.mark.parametrize("status_code", [204, 503])
async def test_a_sender_that_lost_its_claim_changes_nothing(
    outbox: AlertOutboxService,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    webhook: respx.Route,
    caplog: pytest.LogCaptureFixture,
    status_code: int,
):
    await _enqueue(outbox, session_factory, _alert())

    async def answer_after_the_lease(request: httpx.Request) -> httpx.Response:
        assert await _claim(session_factory, frozen_clock.advance(30)) is not None
        return httpx.Response(status_code)

    webhook.mock(side_effect=answer_after_the_lease)

    with caplog.at_level(logging.WARNING, logger="pulseops"):
        await outbox.dispatch_due()

    [row] = await _waiting(session_factory)  # the second claim stands
    assert (row.attempts, row.last_error) == (2, None)
    assert row.next_attempt_at == frozen_clock.now() + CLAIM_LEASE
    assert await _history(session_factory) == []
    assert _fields(caplog, "alert.claim_lost") == [
        {"alert_event": "incident.opened", "delivery_id": str(row.id), "attempt": 1}
    ]


# --- secrets -----------------------------------------------------------------------------------


async def test_the_webhook_url_is_in_no_row_and_no_log(
    outbox: AlertOutboxService,
    session_factory: SessionFactory,
    webhook: respx.Route,
    caplog: pytest.LogCaptureFixture,
):
    webhook.mock(side_effect=httpx.ConnectError(f"refused by {WEBHOOK_URL}"))
    await _enqueue(outbox, session_factory, _alert())

    with caplog.at_level(logging.DEBUG, logger="pulseops"):
        await outbox.dispatch_due()

    [row] = await _waiting(session_factory)
    logged = str([getattr(record, "pulseops_fields", None) for record in caplog.records])
    for text in (json.dumps(row.payload), str(row.last_error), caplog.text, logged):
        assert "secret-path-token" not in text


# --- dispatching beside another task (`audit watch`) -----------------------------------------------


async def test_leaving_the_dispatching_block_sends_what_was_queued_last(
    outbox: AlertOutboxService, session_factory: SessionFactory, webhook: respx.Route
):
    async with outbox.dispatching(interval=timedelta(days=1)):
        await _enqueue(outbox, session_factory, _alert())

    assert webhook.call_count == 1
    assert await _waiting(session_factory) == []


async def test_the_dispatching_block_keeps_sending_every_interval(
    outbox: AlertOutboxService, session_factory: SessionFactory, webhook: respx.Route
):
    sent = asyncio.Event()

    def accept(request: httpx.Request) -> httpx.Response:
        sent.set()
        return httpx.Response(204)

    webhook.mock(side_effect=accept)

    async with outbox.dispatching(interval=timedelta(0)), asyncio.timeout(5):
        await _enqueue(outbox, session_factory, _alert())
        await sent.wait()  # sent while the block still runs


async def test_after_the_grace_the_rest_stays_queued(
    outbox: AlertOutboxService,
    session_factory: SessionFactory,
    webhook: respx.Route,
    monkeypatch: pytest.MonkeyPatch,
):
    await _enqueue(outbox, session_factory, *(_alert(str(n), None) for n in range(3)))
    answer = asyncio.Event()
    asked = asyncio.Event()

    async def slow(request: httpx.Request) -> httpx.Response:
        asked.set()
        await answer.wait()
        return httpx.Response(204)

    webhook.mock(side_effect=slow)

    real_stop = outbox.stop

    def stop_then_answer() -> None:
        real_stop()
        answer.set()  # the attempt under way is finished, never cancelled

    monkeypatch.setattr(outbox, "stop", stop_then_answer)

    async with outbox.dispatching(grace_seconds=0):
        await asked.wait()

    assert webhook.call_count == 1
    assert len(await _history(session_factory)) == 1
    assert len(await _waiting(session_factory)) == 2


async def test_a_database_failure_does_not_end_the_dispatching_block(
    outbox: AlertOutboxService,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
):
    runs = 0

    async def unavailable() -> int:
        nonlocal runs
        runs += 1
        msg = "Database unavailable: locked"
        raise DatabaseUnavailableError(msg)

    monkeypatch.setattr(outbox, "dispatch_due", unavailable)

    with caplog.at_level(logging.WARNING, logger=alert_outbox.__name__):
        async with outbox.dispatching(interval=timedelta(days=1)):
            await asyncio.sleep(0)

    assert runs >= 1
    assert _fields(caplog, "alert.dispatch_failed") == [{"code": "database_unavailable"}] * runs


def test_attempts_log_a_status_or_an_error_class():
    assert Attempt(ok=True, retryable=False, status_code=204).log_fields() == {"status_code": 204}
    assert Attempt(ok=False, retryable=True, error_class="ReadTimeout").log_fields() == {
        "error_class": "ReadTimeout"
    }
