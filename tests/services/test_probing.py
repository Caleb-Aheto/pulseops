"""``ProbeService`` end to end: real HttpProber (respx), real database, frozen clock (§7, §8).

Invariants I1, I3 and I5 (§6.4) are checked after every probe of the lifecycle scenario.
"""

import asyncio
import json
import logging
import uuid
from collections.abc import AsyncIterator, Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Self

import httpx
import pytest
import respx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from tests.conftest import FrozenClock

from pulseops.core.config import Settings
from pulseops.core.errors import NotFoundError, RateLimitedError
from pulseops.db.models import Incident, Monitor, ProbeRun
from pulseops.domain.enums import (
    AlertDeliveryStatus,
    AlertEvent,
    IncidentStatus,
    MonitorStatus,
    ProbeOutcome,
    ProbeTrigger,
    Severity,
    TlsAlertLevel,
)
from pulseops.domain.tls_policy import NOT_APPLICABLE, TlsObservation
from pulseops.probes import tls
from pulseops.probes.http import HttpProber, ProbeHttpClients
from pulseops.probes.result import ProbeSpec
from pulseops.probes.tls import TlsInspector
from pulseops.schemas.monitors import MonitorCreate, MonitorRead, MonitorUpdate
from pulseops.schemas.probes import ProbeRunRead
from pulseops.services.alert_deliveries import AlertDeliveryService
from pulseops.services.alerts import Alert, DeliveryOutcome, WebhookNotifier
from pulseops.services.incidents import IncidentService
from pulseops.services.monitors import MonitorService
from pulseops.services.probing import ProbeService, open_probe_service

URL = "https://payments.example.test/health"
INTERVAL = 60
COOLDOWN = 300

type SessionFactory = async_sessionmaker[AsyncSession]


async def _never_sleep(seconds: float) -> None:
    msg = f"unexpected retry backoff of {seconds}s: these tests use non-retryable outcomes"
    raise AssertionError(msg)


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    """A respx router that fails on any unmocked request."""
    with respx.mock(assert_all_mocked=True, assert_all_called=False) as mock:
        yield mock


@pytest.fixture
def route(router: respx.MockRouter) -> respx.Route:
    """The monitored URL, answering 200 until a test says otherwise."""
    return router.get(URL).mock(return_value=httpx.Response(200))


@pytest.fixture
async def prober(settings: Settings, frozen_clock: FrozenClock) -> AsyncIterator[HttpProber]:
    async with ProbeHttpClients(settings) as clients:
        yield HttpProber(
            verified_client=clients.verified,
            unverified_client=clients.unverified,
            settings=settings,
            clock=frozen_clock,
            sleep=_never_sleep,
        )


@pytest.fixture
def service(
    session_factory: SessionFactory,
    prober: HttpProber,
    frozen_clock: FrozenClock,
    settings: Settings,
) -> ProbeService:
    return ProbeService(session_factory, prober, frozen_clock, settings)


@pytest.fixture
def incidents(session_factory: SessionFactory, frozen_clock: FrozenClock) -> IncidentService:
    return IncidentService(session_factory, frozen_clock)


async def _create_monitor(
    session_factory: SessionFactory, clock: FrozenClock, **values: object
) -> MonitorRead:
    data = MonitorCreate.model_validate(
        {
            "name": "payments-api",
            "url": URL,
            "interval_seconds": INTERVAL,
            "failure_threshold": 3,
            "recovery_threshold": 2,
            "reopen_cooldown_seconds": COOLDOWN,
        }
        | values
    )
    return await MonitorService(session_factory, clock).create(data)


@pytest.fixture
async def monitor(session_factory: SessionFactory, frozen_clock: FrozenClock) -> MonitorRead:
    return await _create_monitor(session_factory, frozen_clock)


@dataclass(frozen=True, slots=True)
class Snapshot:
    """The monitor row, its incidents (oldest first) and its probe runs, read fresh."""

    monitor: Monitor
    incidents: Sequence[Incident]
    runs: Sequence[ProbeRun]

    @property
    def open_incidents(self) -> list[Incident]:
        return [i for i in self.incidents if i.status is IncidentStatus.OPEN]


async def _snapshot(session_factory: SessionFactory, monitor_id: uuid.UUID) -> Snapshot:
    async with session_factory() as session:
        monitor = await session.get(Monitor, monitor_id)
        assert monitor is not None
        incidents = await session.execute(
            select(Incident).where(Incident.monitor_id == monitor_id).order_by(Incident.opened_at)
        )
        runs = await session.execute(
            select(ProbeRun).where(ProbeRun.monitor_id == monitor_id).order_by(ProbeRun.started_at)
        )
        return Snapshot(monitor, incidents.scalars().all(), runs.scalars().all())


def _assert_invariants(snapshot: Snapshot) -> None:
    """I1, I3 and I5 of ARCHITECTURE §6.4."""
    monitor = snapshot.monitor
    assert len(snapshot.open_incidents) <= 1, "I1: at most one OPEN incident"
    assert (monitor.status is MonitorStatus.DOWN) == bool(snapshot.open_incidents), "I3"
    assert monitor.consecutive_failures == 0 or monitor.consecutive_successes == 0, "I5"


def _events(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [record.event for record in caplog.records if hasattr(record, "event")]


# --- the lifecycle scenario ----------------------------------------------------------------


async def test_incident_lifecycle_open_extend_resolve_reopen_and_new_incident(
    service: ProbeService,
    incidents: IncidentService,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    route: respx.Route,
    monitor: MonitorRead,
):
    async def probe(status_code: int) -> Snapshot:
        route.mock(return_value=httpx.Response(status_code))
        frozen_clock.advance(INTERVAL)
        run = await service.run_scheduled(monitor.id)
        assert run.trigger is ProbeTrigger.SCHEDULED
        snapshot = await _snapshot(session_factory, monitor.id)
        _assert_invariants(snapshot)
        return snapshot

    # F - 1 failures: no incident yet, status unchanged.
    for expected_failures in (1, 2):
        state = await probe(500)
        assert state.incidents == []
        assert state.monitor.status is MonitorStatus.UNKNOWN
        assert state.monitor.consecutive_failures == expected_failures

    # The F-th failure OPENs an incident.
    state = await probe(500)
    [incident] = state.incidents
    assert incident.status is IncidentStatus.OPEN
    assert incident.title == "payments-api is down: status_mismatch"
    assert incident.failed_probe_count == 3
    assert incident.opening_probe_run_id == state.runs[-1].id
    assert incident.opened_at == frozen_clock.now()
    assert incident.last_error == "Unexpected status 500; expected 200"
    assert state.monitor.status is MonitorStatus.DOWN
    assert state.monitor.last_status_change_at == frozen_clock.now()
    assert state.monitor.last_probe_at == frozen_clock.now()
    incident_id = incident.id
    acknowledged = await incidents.acknowledge(incident_id)
    assert acknowledged.acknowledged_at is not None

    # Another failure EXTENDs it.
    state = await probe(503)
    [incident] = state.incidents
    assert incident.id == incident_id
    assert incident.failed_probe_count == 4
    assert incident.last_error == "Unexpected status 503; expected 200"
    assert state.monitor.consecutive_failures == 4

    # R - 1 successes keep it open and the monitor DOWN.
    went_down_at = state.monitor.last_status_change_at
    state = await probe(200)
    assert state.open_incidents[0].id == incident_id
    assert state.monitor.status is MonitorStatus.DOWN
    assert state.monitor.last_status_change_at == went_down_at
    assert (state.monitor.consecutive_failures, state.monitor.consecutive_successes) == (0, 1)

    # The R-th success RESOLVEs it.
    state = await probe(200)
    [incident] = state.incidents
    assert incident.status is IncidentStatus.RESOLVED
    assert incident.resolved_at == frozen_clock.now()
    assert incident.resolving_probe_run_id == state.runs[-1].id
    assert state.monitor.status is MonitorStatus.UP
    assert state.monitor.last_status_change_at == frozen_clock.now()
    resolved_at = frozen_clock.now()

    # A failure streak within the cooldown REOPENs the same incident.
    for _ in range(3):
        state = await probe(500)
    assert (frozen_clock.now() - resolved_at).total_seconds() < COOLDOWN
    [incident] = state.incidents
    assert incident.id == incident_id
    assert incident.status is IncidentStatus.OPEN
    assert incident.reopen_count == 1
    assert incident.resolved_at is None
    assert incident.resolving_probe_run_id is None
    assert incident.acknowledged_at is None
    assert incident.failed_probe_count == 5
    assert state.monitor.status is MonitorStatus.DOWN

    # Resolve again, wait out the cooldown: the next failure streak opens a NEW incident.
    for _ in range(2):
        state = await probe(200)
    assert state.open_incidents == []
    frozen_clock.advance(COOLDOWN)
    for _ in range(3):
        state = await probe(500)
    first, second = state.incidents
    assert first.id == incident_id
    assert first.status is IncidentStatus.RESOLVED
    assert first.reopen_count == 1
    assert second.id != incident_id
    assert second.status is IncidentStatus.OPEN
    assert second.reopen_count == 0
    assert second.failed_probe_count == 3


async def test_scheduled_probe_logs_probe_completed_then_the_incident_event(
    service: ProbeService,
    route: respx.Route,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    caplog: pytest.LogCaptureFixture,
):
    monitor = await _create_monitor(session_factory, frozen_clock, failure_threshold=1)
    route.mock(return_value=httpx.Response(500))

    with caplog.at_level(logging.INFO, logger="pulseops.services"):
        run = await service.run_scheduled(monitor.id)

    assert _events(caplog) == ["probe.completed", "incident.opened"]
    completed, opened = caplog.records
    assert completed.pulseops_fields == {
        "monitor_id": str(monitor.id),
        "outcome": "failure",
        "status_code": 500,
        "duration_ms": run.duration_ms,
        "attempts": 1,
        "trigger": "scheduled",
    }
    [incident] = (await _snapshot(session_factory, monitor.id)).incidents
    assert opened.pulseops_fields == {
        "incident_id": str(incident.id),
        "monitor_id": str(monitor.id),
    }


async def test_scheduled_success_from_unknown_marks_the_monitor_up(
    service: ProbeService, route: respx.Route, monitor: MonitorRead, session_factory: SessionFactory
):
    run = await service.run_scheduled(monitor.id)

    state = await _snapshot(session_factory, monitor.id)
    assert run.outcome is ProbeOutcome.SUCCESS
    assert run.status_code == 200
    assert state.monitor.status is MonitorStatus.UP
    assert state.monitor.consecutive_successes == 1
    assert [r.id for r in state.runs] == [run.id]


async def test_transport_error_title_uses_the_error_type(
    service: ProbeService,
    route: respx.Route,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
):
    monitor = await _create_monitor(session_factory, frozen_clock, failure_threshold=1)
    route.mock(side_effect=httpx.InvalidURL("bad host"))

    await service.run_scheduled(monitor.id)

    [incident] = (await _snapshot(session_factory, monitor.id)).incidents
    assert incident.title == "payments-api is down: invalid_url"


async def test_scheduled_probe_of_an_unknown_monitor_raises_not_found(service: ProbeService):
    with pytest.raises(NotFoundError) as exc:
        await service.run_scheduled(uuid.uuid4())

    assert exc.value.code == "monitor_not_found"


# --- manual probes (ADR-5) -----------------------------------------------------------------


async def test_manual_probes_persist_trigger_manual_and_leave_state_unchanged(
    service: ProbeService,
    route: respx.Route,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
):
    monitor = await _create_monitor(session_factory, frozen_clock, failure_threshold=1)
    route.mock(return_value=httpx.Response(500))
    before = await _snapshot(session_factory, monitor.id)

    runs = [await service.run_manual(monitor.id, force=True) for _ in range(3)]

    after = await _snapshot(session_factory, monitor.id)
    assert [run.trigger for run in runs] == [ProbeTrigger.MANUAL] * 3
    assert [run.trigger for run in after.runs] == [ProbeTrigger.MANUAL] * 3
    assert {run.outcome for run in runs} == {ProbeOutcome.FAILURE}
    assert after.incidents == []
    assert after.monitor.status is MonitorStatus.UNKNOWN
    assert after.monitor.consecutive_failures == before.monitor.consecutive_failures == 0
    assert after.monitor.last_probe_at is None
    assert after.monitor.last_status_change_at is None


async def test_manual_success_does_not_resolve_an_open_incident(
    service: ProbeService,
    route: respx.Route,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
):
    monitor = await _create_monitor(
        session_factory, frozen_clock, failure_threshold=1, recovery_threshold=1
    )
    route.mock(return_value=httpx.Response(500))
    await service.run_scheduled(monitor.id)
    route.mock(return_value=httpx.Response(200))

    await service.run_manual(monitor.id)

    state = await _snapshot(session_factory, monitor.id)
    _assert_invariants(state)
    assert len(state.open_incidents) == 1
    assert state.monitor.status is MonitorStatus.DOWN
    assert (state.monitor.consecutive_failures, state.monitor.consecutive_successes) == (1, 0)


async def test_second_manual_probe_within_cooldown_raises_rate_limited_with_ceiling(
    service: ProbeService, route: respx.Route, monitor: MonitorRead, frozen_clock: FrozenClock
):
    await service.run_manual(monitor.id)
    frozen_clock.advance(10.5)  # 19.5 s of the 30 s cooldown remain

    with pytest.raises(RateLimitedError) as exc:
        await service.run_manual(monitor.id)

    assert exc.value.retry_after == 20
    assert exc.value.code == "manual_probe_cooldown"
    assert exc.value.http_status == 429
    assert exc.value.exit_code == 6
    assert route.call_count == 1


async def test_manual_probe_is_allowed_once_the_cooldown_has_elapsed(
    service: ProbeService,
    route: respx.Route,
    monitor: MonitorRead,
    frozen_clock: FrozenClock,
    session_factory: SessionFactory,
):
    await service.run_manual(monitor.id)
    frozen_clock.advance(30)

    await service.run_manual(monitor.id)

    assert len((await _snapshot(session_factory, monitor.id)).runs) == 2


async def test_force_bypasses_the_manual_cooldown(
    service: ProbeService, route: respx.Route, monitor: MonitorRead, session_factory: SessionFactory
):
    await service.run_manual(monitor.id)

    await service.run_manual(monitor.id, force=True)

    assert len((await _snapshot(session_factory, monitor.id)).runs) == 2


async def test_scheduled_runs_do_not_start_the_manual_cooldown(
    service: ProbeService, route: respx.Route, monitor: MonitorRead
):
    await service.run_scheduled(monitor.id)

    run = await service.run_manual(monitor.id)

    assert run.trigger is ProbeTrigger.MANUAL


async def test_zero_manual_cooldown_disables_rate_limiting(
    session_factory: SessionFactory,
    prober: HttpProber,
    frozen_clock: FrozenClock,
    settings: Settings,
    route: respx.Route,
    monitor: MonitorRead,
):
    service = ProbeService(
        session_factory,
        prober,
        frozen_clock,
        settings.model_copy(update={"manual_probe_cooldown_seconds": 0}),
    )

    await service.run_manual(monitor.id)
    await service.run_manual(monitor.id)

    assert route.call_count == 2


async def test_paused_monitor_can_be_probed_manually(
    service: ProbeService,
    route: respx.Route,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
):
    monitor = await _create_monitor(session_factory, frozen_clock, enabled=False)

    run = await service.run_manual(monitor.id)

    assert run.outcome is ProbeOutcome.SUCCESS


async def test_manual_probe_of_an_unknown_monitor_raises_not_found(service: ProbeService):
    with pytest.raises(NotFoundError) as exc:
        await service.run_manual(uuid.uuid4())

    assert exc.value.code == "monitor_not_found"


async def test_open_probe_service_runs_probes_with_shared_clients(
    session_factory: SessionFactory,
    settings: Settings,
    frozen_clock: FrozenClock,
    route: respx.Route,
    monitor: MonitorRead,
):
    async with open_probe_service(session_factory, settings, frozen_clock) as service:
        run = await service.run_manual(monitor.id)

    assert run.outcome is ProbeOutcome.SUCCESS
    assert run.started_at == frozen_clock.now()
    assert route.call_count == 1


# --- reset_streaks (§8.4) ------------------------------------------------------------------


async def test_reset_streaks_without_an_open_incident_sets_unknown(
    service: ProbeService,
    route: respx.Route,
    monitor: MonitorRead,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
):
    await service.run_scheduled(monitor.id)
    route.mock(return_value=httpx.Response(500))
    await service.run_scheduled(monitor.id)
    frozen_clock.advance(INTERVAL)

    reset = await service.reset_streaks(monitor.id)

    assert reset.status is MonitorStatus.UNKNOWN
    assert (reset.consecutive_failures, reset.consecutive_successes) == (0, 0)
    assert reset.last_status_change_at == frozen_clock.now()
    stored = (await _snapshot(session_factory, monitor.id)).monitor
    assert stored.status is MonitorStatus.UNKNOWN
    assert (stored.consecutive_failures, stored.consecutive_successes) == (0, 0)


async def test_reset_streaks_with_an_open_incident_keeps_down(
    service: ProbeService,
    route: respx.Route,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
):
    monitor = await _create_monitor(session_factory, frozen_clock, failure_threshold=1)
    route.mock(return_value=httpx.Response(500))
    await service.run_scheduled(monitor.id)
    went_down_at = frozen_clock.now()
    route.mock(return_value=httpx.Response(200))
    frozen_clock.advance(INTERVAL)
    await service.run_scheduled(monitor.id)  # 1 of R=2 successes

    reset = await service.reset_streaks(monitor.id)

    assert reset.status is MonitorStatus.DOWN
    assert (reset.consecutive_failures, reset.consecutive_successes) == (0, 0)
    assert reset.last_status_change_at == went_down_at
    _assert_invariants(await _snapshot(session_factory, monitor.id))


async def test_reset_streaks_of_an_unknown_monitor_raises_not_found(service: ProbeService):
    with pytest.raises(NotFoundError) as exc:
        await service.reset_streaks(uuid.uuid4())

    assert exc.value.code == "monitor_not_found"


# --- alerts (§8.6) -------------------------------------------------------------------------

WEBHOOK_URL = "https://hooks.example.test/alerts/secret-token"


class RecordingNotifier:
    """An ``AlertNotifier`` that keeps every alert it is handed."""

    def __init__(self) -> None:
        self.alerts: list[Alert] = []

    def notify(self, alert: Alert) -> None:
        self.alerts.append(alert)


class ExplodingNotifier:
    """A notifier that raises: shows whether ``notify`` runs inside the transaction."""

    def notify(self, alert: Alert) -> None:
        msg = "notifier failure"
        raise RuntimeError(msg)


@pytest.fixture
def notifier() -> RecordingNotifier:
    return RecordingNotifier()


@pytest.fixture
def alerting_service(
    session_factory: SessionFactory,
    prober: HttpProber,
    frozen_clock: FrozenClock,
    settings: Settings,
    notifier: RecordingNotifier,
) -> ProbeService:
    return ProbeService(session_factory, prober, frozen_clock, settings, notifier=notifier)


async def _scheduled(
    service: ProbeService, route: respx.Route, clock: FrozenClock, monitor_id: uuid.UUID, code: int
) -> None:
    route.mock(return_value=httpx.Response(code))
    clock.advance(INTERVAL)
    await service.run_scheduled(monitor_id)


async def test_scheduled_probes_alert_on_open_resolve_and_reopen_only(
    alerting_service: ProbeService,
    notifier: RecordingNotifier,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    route: respx.Route,
    monitor: MonitorRead,
):
    async def run(*codes: int) -> list[AlertEvent]:
        before = len(notifier.alerts)
        for code in codes:
            await _scheduled(alerting_service, route, frozen_clock, monitor.id, code)
        return [alert.event for alert in notifier.alerts[before:]]

    assert await run(500, 500) == []  # below the failure threshold: NONE
    assert await run(500) == [AlertEvent.INCIDENT_OPENED]
    assert await run(503) == []  # EXTEND never alerts
    assert await run(200) == []  # below the recovery threshold
    assert await run(200) == [AlertEvent.INCIDENT_RESOLVED]
    assert await run(500, 500, 500) == [AlertEvent.INCIDENT_REOPENED]  # within the cooldown

    [incident] = (await _snapshot(session_factory, monitor.id)).incidents
    opened, resolved, reopened = notifier.alerts
    for alert in (opened, resolved, reopened):
        assert alert.monitor is not None
        assert (alert.monitor.id, alert.monitor.name, alert.monitor.url) == (
            monitor.id,
            "payments-api",
            URL,
        )
        assert alert.incident is not None
        assert alert.incident.id == incident.id
    assert opened.severity is Severity.CRITICAL
    assert opened.incident is not None
    assert opened.incident.status is IncidentStatus.OPEN
    assert resolved.severity is Severity.INFO
    assert resolved.incident is not None
    assert resolved.incident.resolved_at == resolved.occurred_at
    assert reopened.incident is not None
    assert reopened.incident.reopen_count == 1


async def test_manual_probes_never_alert(
    alerting_service: ProbeService,
    notifier: RecordingNotifier,
    route: respx.Route,
    frozen_clock: FrozenClock,
    monitor: MonitorRead,
):
    route.mock(return_value=httpx.Response(500))
    for _ in range(4):
        await alerting_service.run_manual(monitor.id, force=True)
        frozen_clock.advance(INTERVAL)

    assert notifier.alerts == []


async def test_alert_is_handed_over_only_after_the_commit(
    session_factory: SessionFactory,
    prober: HttpProber,
    frozen_clock: FrozenClock,
    settings: Settings,
    route: respx.Route,
    monitor: MonitorRead,
):
    service = ProbeService(
        session_factory, prober, frozen_clock, settings, notifier=ExplodingNotifier()
    )
    for _ in range(2):
        await _scheduled(service, route, frozen_clock, monitor.id, 500)

    with pytest.raises(RuntimeError, match="notifier failure"):
        await _scheduled(service, route, frozen_clock, monitor.id, 500)

    # The notifier ran after the commit: its failure rolled nothing back.
    snapshot = await _snapshot(session_factory, monitor.id)
    assert len(snapshot.runs) == 3
    assert [incident.status for incident in snapshot.incidents] == [IncidentStatus.OPEN]
    assert snapshot.monitor.status is MonitorStatus.DOWN


async def test_webhook_receives_the_opened_incident(
    router: respx.MockRouter,
    route: respx.Route,
    session_factory: SessionFactory,
    prober: HttpProber,
    frozen_clock: FrozenClock,
    settings: Settings,
    monitor: MonitorRead,
):
    webhook = router.post(WEBHOOK_URL).mock(return_value=httpx.Response(204))
    async with httpx.AsyncClient() as client:
        notifier = WebhookNotifier(client, WEBHOOK_URL)
        service = ProbeService(session_factory, prober, frozen_clock, settings, notifier=notifier)
        for _ in range(3):
            await _scheduled(service, route, frozen_clock, monitor.id, 500)
        await notifier.aclose()

    [incident] = (await _snapshot(session_factory, monitor.id)).incidents
    payload = json.loads(webhook.calls.last.request.content)
    assert webhook.call_count == 1
    assert payload["event"] == "incident.opened"
    assert payload["severity"] == "critical"
    assert payload["title"] == "payments-api is down: status_mismatch"
    assert payload["monitor"] == {"id": str(monitor.id), "name": "payments-api", "url": URL}
    assert payload["incident"]["id"] == str(incident.id)
    assert payload["incident"]["failed_probe_count"] == 3
    assert payload["timestamp"] == "2026-01-01T12:03:00Z"
    assert payload["content"].startswith("[PulseOps] CRITICAL: payments-api is down")


@pytest.mark.parametrize(
    "failure",
    [httpx.Response(500), httpx.ConnectError("refused"), httpx.ReadTimeout("slow")],
)
async def test_failing_webhook_never_rolls_back_the_probe_or_incident(
    router: respx.MockRouter,
    route: respx.Route,
    session_factory: SessionFactory,
    prober: HttpProber,
    frozen_clock: FrozenClock,
    settings: Settings,
    monitor: MonitorRead,
    caplog: pytest.LogCaptureFixture,
    failure: httpx.Response | Exception,
):
    webhook = router.post(WEBHOOK_URL)
    if isinstance(failure, Exception):
        webhook.mock(side_effect=failure)
    else:
        webhook.mock(return_value=failure)
    waits: list[float] = []

    async def no_wait(seconds: float) -> None:
        waits.append(seconds)

    history = AlertDeliveryService(session_factory, frozen_clock, settings)
    recorded = asyncio.Event()

    class SignallingRecorder:
        """Records through the real service, then signals that the delivery has ended."""

        async def record(self, outcome: DeliveryOutcome) -> None:
            await history.record(outcome)
            recorded.set()

    async with httpx.AsyncClient() as client:
        notifier = WebhookNotifier(
            client, WEBHOOK_URL, sleep=no_wait, recorder=SignallingRecorder()
        )
        service = ProbeService(session_factory, prober, frozen_clock, settings, notifier=notifier)
        with caplog.at_level(logging.INFO):
            for _ in range(3):
                await _scheduled(service, route, frozen_clock, monitor.id, 500)
            # Let the background delivery finish its retries (a safety net, never reached).
            async with asyncio.timeout(5):
                await recorded.wait()
            await notifier.aclose()

    snapshot = await _snapshot(session_factory, monitor.id)
    assert len(snapshot.runs) == 3
    assert [incident.status for incident in snapshot.incidents] == [IncidentStatus.OPEN]
    _assert_invariants(snapshot)
    # Transient failures are retried (ADR-13), after the probe transaction has committed.
    assert webhook.call_count == 3
    assert waits == [1.0, 2.0]
    events = _events(caplog)
    assert events.index("incident.opened") < events.index("alert.retrying")
    assert events[-1] == "alert.failed"
    [delivery] = (await history.list()).items
    assert (delivery.event_type, delivery.status, delivery.attempts) == (
        AlertEvent.INCIDENT_OPENED,
        AlertDeliveryStatus.FAILED,
        3,
    )
    assert delivery.monitor_id == monitor.id


async def test_hanging_webhook_does_not_delay_the_scheduled_probe(
    router: respx.MockRouter,
    route: respx.Route,
    session_factory: SessionFactory,
    prober: HttpProber,
    frozen_clock: FrozenClock,
    settings: Settings,
    monitor: MonitorRead,
):
    answer = asyncio.Event()

    async def hang(request: httpx.Request) -> httpx.Response:
        await answer.wait()
        return httpx.Response(200)

    router.post(WEBHOOK_URL).mock(side_effect=hang)
    async with httpx.AsyncClient() as client:
        notifier = WebhookNotifier(client, WEBHOOK_URL)
        service = ProbeService(session_factory, prober, frozen_clock, settings, notifier=notifier)
        for _ in range(3):
            await _scheduled(service, route, frozen_clock, monitor.id, 500)

        # run_scheduled returned while the webhook still has not answered.
        assert notifier.pending == 1
        snapshot = await _snapshot(session_factory, monitor.id)
        assert [incident.status for incident in snapshot.incidents] == [IncidentStatus.OPEN]
        await notifier.aclose(grace_seconds=0)

    assert notifier.pending == 0


# --- TLS certificate expiry (#48, §7.3) ----------------------------------------------------


class ScriptedInspector:
    """A ``CertificateInspector`` that answers each inspection from a script, in order."""

    def __init__(self, *observations: TlsObservation | None) -> None:
        self.observations = list(observations)
        self.specs: list[ProbeSpec] = []

    async def inspect(self, spec: ProbeSpec) -> TlsObservation | None:
        self.specs.append(spec)
        return self.observations.pop(0)


def expiring_in(clock: FrozenClock, delta: timedelta) -> TlsObservation:
    """An inspection that read a certificate expiring ``delta`` after the probe time."""
    # Each scheduled probe below advances the clock by one interval first.
    return TlsObservation(
        applicable=True, expires_at=clock.now() + timedelta(seconds=INTERVAL) + delta
    )


def tls_service(
    session_factory: SessionFactory,
    prober: HttpProber,
    clock: FrozenClock,
    settings: Settings,
    inspector: ScriptedInspector | TlsInspector,
    notifier: RecordingNotifier | ExplodingNotifier | None = None,
) -> ProbeService:
    return ProbeService(
        session_factory, prober, clock, settings, notifier=notifier, tls_inspector=inspector
    )


def _tls_alerts(notifier: RecordingNotifier) -> list[Alert]:
    return [alert for alert in notifier.alerts if alert.event is AlertEvent.TLS_EXPIRY]


async def test_a_scheduled_probe_stores_the_certificate_expiry(
    session_factory: SessionFactory,
    prober: HttpProber,
    frozen_clock: FrozenClock,
    settings: Settings,
    route: respx.Route,
    monitor: MonitorRead,
    notifier: RecordingNotifier,
):
    observation = expiring_in(frozen_clock, timedelta(days=64))
    inspector = ScriptedInspector(observation)
    service = tls_service(session_factory, prober, frozen_clock, settings, inspector, notifier)

    await _scheduled(service, route, frozen_clock, monitor.id, 200)

    stored = (await _snapshot(session_factory, monitor.id)).monitor
    assert stored.tls_expires_at == observation.expires_at
    assert stored.tls_alert_level is TlsAlertLevel.NONE
    assert notifier.alerts == []
    # The inspector sees the same spec as the HTTP prober.
    [inspected] = inspector.specs
    assert inspected.url == URL
    assert inspected.timeout_seconds == monitor.timeout_seconds


async def test_tls_alerts_fire_once_per_worse_level_and_renewal_resets_silently(
    session_factory: SessionFactory,
    prober: HttpProber,
    frozen_clock: FrozenClock,
    settings: Settings,
    route: respx.Route,
    monitor: MonitorRead,
    notifier: RecordingNotifier,
):
    days = timedelta(days=1)
    script = [
        (64 * days, TlsAlertLevel.NONE, False),
        (12 * days, TlsAlertLevel.WARNING, True),
        (11 * days, TlsAlertLevel.WARNING, False),  # same level: deduplicated
        (5 * days, TlsAlertLevel.CRITICAL, True),
        (4 * days, TlsAlertLevel.CRITICAL, False),
        (90 * days, TlsAlertLevel.NONE, False),  # renewed: reset without an alert
        (13 * days, TlsAlertLevel.WARNING, True),  # the next approach alerts again
        (-days, TlsAlertLevel.EXPIRED, True),
        (-2 * days, TlsAlertLevel.EXPIRED, False),
    ]
    inspector = ScriptedInspector()
    service = tls_service(session_factory, prober, frozen_clock, settings, inspector, notifier)

    for delta, level, alerts in script:
        inspector.observations.append(expiring_in(frozen_clock, delta))
        before = len(_tls_alerts(notifier))
        await _scheduled(service, route, frozen_clock, monitor.id, 200)

        stored = (await _snapshot(session_factory, monitor.id)).monitor
        assert stored.tls_alert_level is level, delta
        assert len(_tls_alerts(notifier)) - before == (1 if alerts else 0), delta

    sent = _tls_alerts(notifier)
    assert [alert.tls.alert_level for alert in sent if alert.tls] == [
        TlsAlertLevel.WARNING,
        TlsAlertLevel.CRITICAL,
        TlsAlertLevel.WARNING,
        TlsAlertLevel.EXPIRED,
    ]
    assert [alert.severity for alert in sent] == [
        Severity.WARNING,
        Severity.CRITICAL,
        Severity.WARNING,
        Severity.CRITICAL,
    ]
    assert all(alert.monitor is not None and alert.monitor.id == monitor.id for alert in sent)


async def test_a_tls_level_change_is_logged_after_the_probe(
    session_factory: SessionFactory,
    prober: HttpProber,
    frozen_clock: FrozenClock,
    settings: Settings,
    route: respx.Route,
    monitor: MonitorRead,
    caplog: pytest.LogCaptureFixture,
):
    observation = expiring_in(frozen_clock, timedelta(days=6))
    service = tls_service(
        session_factory, prober, frozen_clock, settings, ScriptedInspector(observation)
    )

    with caplog.at_level(logging.INFO, logger="pulseops.services"):
        await _scheduled(service, route, frozen_clock, monitor.id, 200)

    assert _events(caplog) == ["probe.completed", "tls.level_changed"]
    assert caplog.records[-1].pulseops_fields == {
        "monitor_id": str(monitor.id),
        "previous_level": "none",
        "alert_level": "critical",
        "expires_at": observation.expires_at.isoformat() if observation.expires_at else None,
    }


async def test_a_failed_inspection_changes_neither_the_probe_nor_the_tls_state(
    session_factory: SessionFactory,
    prober: HttpProber,
    frozen_clock: FrozenClock,
    settings: Settings,
    route: respx.Route,
    notifier: RecordingNotifier,
):
    monitor = await _create_monitor(session_factory, frozen_clock, failure_threshold=1)
    warning = expiring_in(frozen_clock, timedelta(days=10))
    inspector = ScriptedInspector(warning, None, None)
    service = tls_service(session_factory, prober, frozen_clock, settings, inspector, notifier)
    await _scheduled(service, route, frozen_clock, monitor.id, 200)
    assert len(_tls_alerts(notifier)) == 1

    # A healthy probe, then a failing one, both while the inspection fails.
    await _scheduled(service, route, frozen_clock, monitor.id, 200)
    after_success = await _snapshot(session_factory, monitor.id)
    await _scheduled(service, route, frozen_clock, monitor.id, 503)
    after_failure = await _snapshot(session_factory, monitor.id)

    for snapshot in (after_success, after_failure):
        assert snapshot.monitor.tls_expires_at == warning.expires_at
        assert snapshot.monitor.tls_alert_level is TlsAlertLevel.WARNING
        _assert_invariants(snapshot)
    assert after_success.monitor.status is MonitorStatus.UP
    assert [run.outcome for run in after_failure.runs] == [
        ProbeOutcome.SUCCESS,
        ProbeOutcome.SUCCESS,
        ProbeOutcome.FAILURE,
    ]
    # The HTTP failure still opens its incident and alerts as usual.
    assert after_failure.monitor.status is MonitorStatus.DOWN
    assert [alert.event for alert in notifier.alerts] == [
        AlertEvent.TLS_EXPIRY,
        AlertEvent.INCIDENT_OPENED,
    ]


async def test_an_http_monitor_is_never_inspected_and_its_tls_state_is_cleared(
    session_factory: SessionFactory,
    prober: HttpProber,
    frozen_clock: FrozenClock,
    settings: Settings,
    router: respx.MockRouter,
    monitor: MonitorRead,
    notifier: RecordingNotifier,
):
    calls: list[str] = []

    async def connect(
        host: str, port: int, *, ssl: object, server_hostname: str
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        calls.append(host)
        msg = "an http target must never be inspected"
        raise AssertionError(msg)

    http_url = "http://payments.example.test/health"
    router.get(URL).mock(return_value=httpx.Response(200))
    router.get(http_url).mock(return_value=httpx.Response(200))
    scripted = ScriptedInspector(expiring_in(frozen_clock, timedelta(days=3)))
    first = tls_service(session_factory, prober, frozen_clock, settings, scripted, notifier)
    frozen_clock.advance(INTERVAL)
    await first.run_scheduled(monitor.id)
    assert (await _snapshot(session_factory, monitor.id)).monitor.tls_alert_level is (
        TlsAlertLevel.CRITICAL
    )
    await MonitorService(session_factory, frozen_clock).update(
        monitor.id, MonitorUpdate(url=http_url)
    )
    inspector = TlsInspector(max_concurrent=1, open_connection=connect)
    service = tls_service(session_factory, prober, frozen_clock, settings, inspector, notifier)

    frozen_clock.advance(INTERVAL)
    await service.run_scheduled(monitor.id)

    stored = (await _snapshot(session_factory, monitor.id)).monitor
    assert calls == []
    assert stored.tls_expires_at is None
    assert stored.tls_alert_level is TlsAlertLevel.NONE
    assert stored.status is MonitorStatus.UP
    assert len(_tls_alerts(notifier)) == 1  # only the earlier critical one


async def test_a_monitor_without_tls_verification_is_cleared(
    session_factory: SessionFactory,
    prober: HttpProber,
    frozen_clock: FrozenClock,
    settings: Settings,
    route: respx.Route,
    monitor: MonitorRead,
):
    inspector = ScriptedInspector(expiring_in(frozen_clock, timedelta(days=30)), NOT_APPLICABLE)
    service = tls_service(session_factory, prober, frozen_clock, settings, inspector)
    await _scheduled(service, route, frozen_clock, monitor.id, 200)

    await _scheduled(service, route, frozen_clock, monitor.id, 200)

    stored = (await _snapshot(session_factory, monitor.id)).monitor
    assert (stored.tls_expires_at, stored.tls_alert_level) == (None, TlsAlertLevel.NONE)


async def test_manual_probes_never_inspect_or_touch_the_tls_state(
    session_factory: SessionFactory,
    prober: HttpProber,
    frozen_clock: FrozenClock,
    settings: Settings,
    route: respx.Route,
    monitor: MonitorRead,
    notifier: RecordingNotifier,
):
    inspector = ScriptedInspector(expiring_in(frozen_clock, timedelta(days=2)))
    service = tls_service(session_factory, prober, frozen_clock, settings, inspector, notifier)

    await service.run_manual(monitor.id)

    stored = (await _snapshot(session_factory, monitor.id)).monitor
    assert inspector.specs == []
    assert (stored.tls_expires_at, stored.tls_alert_level) == (None, TlsAlertLevel.NONE)
    assert notifier.alerts == []


async def test_the_tls_alert_is_handed_over_only_after_the_commit(
    session_factory: SessionFactory,
    prober: HttpProber,
    frozen_clock: FrozenClock,
    settings: Settings,
    route: respx.Route,
    monitor: MonitorRead,
):
    inspector = ScriptedInspector(expiring_in(frozen_clock, timedelta(days=1)))
    service = tls_service(
        session_factory, prober, frozen_clock, settings, inspector, ExplodingNotifier()
    )

    with pytest.raises(RuntimeError, match="notifier failure"):
        await _scheduled(service, route, frozen_clock, monitor.id, 200)

    # The notifier ran after the commit: the run and the new level are kept.
    snapshot = await _snapshot(session_factory, monitor.id)
    assert len(snapshot.runs) == 1
    assert snapshot.monitor.tls_alert_level is TlsAlertLevel.CRITICAL


async def test_open_probe_service_inspects_https_targets_of_scheduled_probes(
    session_factory: SessionFactory,
    settings: Settings,
    frozen_clock: FrozenClock,
    route: respx.Route,
    monitor: MonitorRead,
    monkeypatch: pytest.MonkeyPatch,
):
    hosts: list[str] = []

    class Writer:
        def get_extra_info(self, name: str) -> Self:
            return self

        def getpeercert(self) -> dict[str, object]:
            return {"notAfter": "Feb 19 12:00:00 2026 GMT"}

        def close(self) -> None:
            hosts.append("closed")

    async def connect(
        host: str, port: int, *, ssl: object, server_hostname: str
    ) -> tuple[None, Writer]:
        hosts.append(server_hostname)
        return None, Writer()

    monkeypatch.setattr(tls, "open_tls_connection", connect)

    async with open_probe_service(session_factory, settings, frozen_clock) as service:
        await _scheduled(service, route, frozen_clock, monitor.id, 200)

    stored = (await _snapshot(session_factory, monitor.id)).monitor
    assert hosts == ["payments.example.test", "closed"]
    assert stored.tls_expires_at is not None
    assert stored.tls_expires_at.isoformat() == "2026-02-19T12:00:00+00:00"
    assert stored.tls_alert_level is TlsAlertLevel.NONE  # 49 days after FROZEN_START


async def test_open_probe_service_survives_an_unreachable_tls_endpoint(
    session_factory: SessionFactory,
    settings: Settings,
    frozen_clock: FrozenClock,
    route: respx.Route,
    monitor: MonitorRead,
    caplog: pytest.LogCaptureFixture,
):
    # The autouse `_no_real_tls_connections` fixture refuses the inspector's connection.
    with caplog.at_level(logging.WARNING, logger="pulseops.probes.tls"):
        async with open_probe_service(session_factory, settings, frozen_clock) as service:
            run = await _scheduled_run(service, route, frozen_clock, monitor.id)

    snapshot = await _snapshot(session_factory, monitor.id)
    assert run.outcome is ProbeOutcome.SUCCESS
    assert snapshot.monitor.status is MonitorStatus.UP
    assert (snapshot.monitor.tls_expires_at, snapshot.monitor.tls_alert_level) == (
        None,
        TlsAlertLevel.NONE,
    )
    assert _events(caplog) == ["tls.inspection_failed"]


async def _scheduled_run(
    service: ProbeService, route: respx.Route, clock: FrozenClock, monitor_id: uuid.UUID
) -> ProbeRunRead:
    route.mock(return_value=httpx.Response(200))
    clock.advance(INTERVAL)
    return await service.run_scheduled(monitor_id)


# --- updated_at, from which overdue is measured (§8.7) ---------------------------------------


async def test_scheduled_probes_and_reschedules_move_updated_at_and_manual_probes_do_not(
    service: ProbeService,
    route: respx.Route,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    monitor: MonitorRead,
):
    async def updated_at() -> datetime:
        return (await _snapshot(session_factory, monitor.id)).monitor.updated_at

    # The worker (re)schedules it; nothing else about a new monitor changes.
    scheduled = frozen_clock.advance(500)
    await service.reset_streaks(monitor.id)
    assert await updated_at() == scheduled

    frozen_clock.advance(500)
    await service.run_manual(monitor.id)
    assert await updated_at() == scheduled

    for status_code in (200, 500):  # a failed check is still a check
        route.mock(return_value=httpx.Response(status_code))
        probed = frozen_clock.advance(INTERVAL)
        await service.run_scheduled(monitor.id)
        assert await updated_at() == probed
