"""``IncidentService``: the I1 conflict retry, list, get and acknowledge (ARCHITECTURE §8, §10)."""

import logging
import uuid
from datetime import datetime, timedelta

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from tests.conftest import FROZEN_START, FrozenClock

from pulseops.core.errors import ConflictError, DomainValidationError, NotFoundError
from pulseops.db.models import Incident, Monitor, ProbeRun
from pulseops.domain.enums import IncidentStatus, MonitorStatus, ProbeOutcome
from pulseops.domain.incident_policy import Action, Decision, evaluate
from pulseops.services.incidents import AppliedDecision, IncidentService

type SessionFactory = async_sessionmaker[AsyncSession]


@pytest.fixture
def service(session_factory: SessionFactory, frozen_clock: FrozenClock) -> IncidentService:
    return IncidentService(session_factory, frozen_clock)


def _monitor(name: str = "payments-api", **values: object) -> Monitor:
    defaults: dict[str, object] = {
        "id": uuid.uuid4(),  # set now, so incidents can reference it before the flush
        "name": name,
        "url": f"https://{name}.example.test/health",
        "created_at": FROZEN_START,
        "updated_at": FROZEN_START,
    }
    return Monitor(**(defaults | values))


def _failed_run(monitor: Monitor, at: datetime = FROZEN_START) -> ProbeRun:
    return ProbeRun(
        monitor_id=monitor.id,
        started_at=at,
        finished_at=at,
        duration_ms=5,
        outcome=ProbeOutcome.FAILURE,
        status_code=500,
        error_type="status_mismatch",
        error_message="Unexpected status 500; expected 200",
    )


def _incident(monitor: Monitor, opened_at: datetime = FROZEN_START, **values: object) -> Incident:
    defaults: dict[str, object] = {
        "monitor_id": monitor.id,
        "title": f"{monitor.name} is down: status_mismatch",
        "opened_at": opened_at,
        "failed_probe_count": 3,
    }
    return Incident(**(defaults | values))


def _resolved(monitor: Monitor, opened_at: datetime, resolved_at: datetime) -> Incident:
    return _incident(monitor, opened_at, status=IncidentStatus.RESOLVED, resolved_at=resolved_at)


async def _all_incidents(session_factory: SessionFactory) -> list[Incident]:
    async with session_factory() as session:
        result = await session.execute(select(Incident).order_by(Incident.opened_at))
        return list(result.scalars().all())


def _events(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [record.event for record in caplog.records if hasattr(record, "event")]


# --- apply: the I1 conflict path (§8.3) ------------------------------------------------------


async def test_unseen_open_incident_conflict_is_retried_once_as_extend(
    service: IncidentService, session_factory: SessionFactory, caplog: pytest.LogCaptureFixture
):
    now = FROZEN_START
    with caplog.at_level(logging.INFO, logger="pulseops.services"):
        async with session_factory() as session, session.begin():
            monitor = _monitor(consecutive_failures=2)
            session.add(monitor)
            await session.flush()
            run = _failed_run(monitor)
            session.add(run)
            await session.flush()
            context = await service.load(session, monitor)
            # Another writer opens an incident after the state was loaded.
            unseen = _incident(monitor, failed_probe_count=7)
            session.add(unseen)
            await session.flush()
            stale = evaluate(context.state, ProbeOutcome.FAILURE, now)
            assert stale.action is Action.OPEN

            applied = await service.apply(
                session, monitor=monitor, run=run, context=context, decision=stale, now=now
            )

    assert applied == AppliedDecision(Decision(Action.EXTEND, MonitorStatus.DOWN, 3, 0), unseen.id)
    [incident] = await _all_incidents(session_factory)
    assert incident.id == unseen.id
    assert incident.status is IncidentStatus.OPEN
    assert incident.failed_probe_count == 8
    assert _events(caplog) == ["incident.conflict"]
    assert caplog.records[0].levelno == logging.WARNING
    assert caplog.records[0].pulseops_fields == {
        "monitor_id": str(monitor.id),
        "action": "open",
    }


async def test_reopen_conflict_rolls_back_the_reopen_and_extends_the_open_incident(
    service: IncidentService, session_factory: SessionFactory
):
    now = FROZEN_START
    async with session_factory() as session, session.begin():
        monitor = _monitor(consecutive_failures=2)
        session.add(monitor)
        await session.flush()
        previous = _resolved(
            monitor, now - timedelta(minutes=30), resolved_at=now - timedelta(seconds=60)
        )
        session.add(previous)
        run = _failed_run(monitor)
        session.add(run)
        await session.flush()
        context = await service.load(session, monitor)
        unseen = _incident(monitor, opened_at=now - timedelta(seconds=10))
        session.add(unseen)
        await session.flush()
        stale = evaluate(context.state, ProbeOutcome.FAILURE, now)
        assert stale.action is Action.REOPEN

        applied = await service.apply(
            session, monitor=monitor, run=run, context=context, decision=stale, now=now
        )

    assert applied.decision.action is Action.EXTEND
    assert applied.incident_id == unseen.id
    old, current = await _all_incidents(session_factory)
    assert old.id == previous.id
    assert old.status is IncidentStatus.RESOLVED
    assert old.reopen_count == 0
    assert current.id == unseen.id
    assert current.failed_probe_count == 4


async def test_other_integrity_errors_are_not_retried(
    service: IncidentService, session_factory: SessionFactory
):
    async with session_factory() as session, session.begin():
        monitor = _monitor(consecutive_failures=2)
        session.add(monitor)
        await session.flush()
        context = await service.load(session, monitor)
        unsaved_run = _failed_run(monitor)
        unsaved_run.id = uuid.uuid4()  # never inserted: the incident's FK fails
        decision = evaluate(context.state, ProbeOutcome.FAILURE, FROZEN_START)

        with pytest.raises(IntegrityError) as exc:
            await service.apply(
                session,
                monitor=monitor,
                run=unsaved_run,
                context=context,
                decision=decision,
                now=FROZEN_START,
            )

    # Rolled back to the savepoint only: the transaction itself still committed.
    assert "FOREIGN KEY" in str(exc.value).upper()
    assert await _all_incidents(session_factory) == []
    async with session_factory() as session:
        assert await session.get(Monitor, monitor.id) is not None


@pytest.mark.parametrize("action", [Action.EXTEND, Action.RESOLVE, Action.REOPEN])
async def test_decision_that_does_not_match_the_context_is_rejected(
    service: IncidentService, session_factory: SessionFactory, action: Action
):
    async with session_factory() as session, session.begin():
        monitor = _monitor()
        session.add(monitor)
        await session.flush()
        run = _failed_run(monitor)
        session.add(run)
        await session.flush()
        context = await service.load(session, monitor)  # no incidents at all

        with pytest.raises(ValueError, match=f"{action.value} decision does not match"):
            await service.apply(
                session,
                monitor=monitor,
                run=run,
                context=context,
                decision=Decision(action, MonitorStatus.DOWN, 1, 0),
                now=FROZEN_START,
            )


# --- get / list --------------------------------------------------------------------------------


async def _seed(session_factory: SessionFactory) -> tuple[Monitor, Monitor, list[Incident]]:
    """Two monitors; incidents: a old resolved, b open (oldest), a open, b resolved (newest)."""
    a, b = _monitor("alpha"), _monitor("bravo")
    start = FROZEN_START
    incidents = [
        _resolved(a, start, resolved_at=start + timedelta(minutes=5)),
        _incident(b, start + timedelta(minutes=1)),
        _incident(a, start + timedelta(minutes=10)),
        _resolved(b, start + timedelta(minutes=20), resolved_at=start + timedelta(minutes=21)),
    ]
    async with session_factory() as session, session.begin():
        session.add_all([a, b])
        await session.flush()
        session.add_all(incidents)
    return a, b, incidents


async def test_get_returns_the_incident(service: IncidentService, session_factory: SessionFactory):
    _, _, incidents = await _seed(session_factory)

    incident = await service.get(incidents[1].id)

    assert incident.id == incidents[1].id
    assert incident.status is IncidentStatus.OPEN
    assert incident.title == "bravo is down: status_mismatch"
    assert incident.opened_at == FROZEN_START + timedelta(minutes=1)


async def test_get_unknown_incident_raises_not_found(service: IncidentService):
    with pytest.raises(NotFoundError) as exc:
        await service.get(uuid.uuid4())

    assert exc.value.code == "incident_not_found"
    assert exc.value.http_status == 404


async def test_list_orders_open_first_then_newest_first(
    service: IncidentService, session_factory: SessionFactory
):
    _, _, incidents = await _seed(session_factory)

    page = await service.list()

    expected = [incidents[2], incidents[1], incidents[3], incidents[0]]
    assert [item.id for item in page.items] == [incident.id for incident in expected]
    assert (page.total, page.limit, page.offset) == (4, 50, 0)


async def test_list_filters_by_status_and_monitor(
    service: IncidentService, session_factory: SessionFactory
):
    alpha, bravo, incidents = await _seed(session_factory)

    open_page = await service.list(status=IncidentStatus.OPEN)
    bravo_page = await service.list(monitor_id=bravo.id)
    alpha_resolved = await service.list(status=IncidentStatus.RESOLVED, monitor_id=alpha.id)

    assert [i.id for i in open_page.items] == [incidents[2].id, incidents[1].id]
    assert [i.id for i in bravo_page.items] == [incidents[1].id, incidents[3].id]
    assert [i.id for i in alpha_resolved.items] == [incidents[0].id]
    assert alpha_resolved.total == 1


async def test_list_pages_with_limit_and_offset(
    service: IncidentService, session_factory: SessionFactory
):
    _, _, incidents = await _seed(session_factory)

    page = await service.list(limit=2, offset=1)

    assert [i.id for i in page.items] == [incidents[1].id, incidents[3].id]
    assert page.total == 4


@pytest.mark.parametrize(("limit", "offset"), [(0, 0), (201, 0), (50, -1)])
async def test_list_rejects_out_of_range_paging(service: IncidentService, limit: int, offset: int):
    with pytest.raises(DomainValidationError):
        await service.list(limit=limit, offset=offset)


# --- acknowledge -------------------------------------------------------------------------------


async def test_acknowledge_sets_acknowledged_at_and_logs(
    service: IncidentService,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    caplog: pytest.LogCaptureFixture,
):
    _, bravo, incidents = await _seed(session_factory)
    frozen_clock.advance(3600)

    with caplog.at_level(logging.INFO, logger="pulseops.services"):
        incident = await service.acknowledge(incidents[1].id)

    assert incident.acknowledged_at == frozen_clock.now()
    assert (await service.get(incidents[1].id)).acknowledged_at == frozen_clock.now()
    assert _events(caplog) == ["incident.acknowledged"]
    assert caplog.records[0].pulseops_fields == {
        "incident_id": str(incidents[1].id),
        "monitor_id": str(bravo.id),
    }


async def test_acknowledging_twice_while_open_is_idempotent(
    service: IncidentService,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    caplog: pytest.LogCaptureFixture,
):
    _, _, incidents = await _seed(session_factory)
    first = await service.acknowledge(incidents[1].id)
    frozen_clock.advance(60)

    with caplog.at_level(logging.INFO, logger="pulseops.services"):
        second = await service.acknowledge(incidents[1].id)

    assert second == first
    assert second.acknowledged_at == FROZEN_START
    assert _events(caplog) == []


async def test_acknowledging_a_resolved_incident_raises_conflict(
    service: IncidentService, session_factory: SessionFactory
):
    _, _, incidents = await _seed(session_factory)

    with pytest.raises(ConflictError) as exc:
        await service.acknowledge(incidents[0].id)

    assert exc.value.code == "incident_resolved"
    assert exc.value.http_status == 409
    assert exc.value.exit_code == 4
    assert (await service.get(incidents[0].id)).acknowledged_at is None


async def test_acknowledging_an_unknown_incident_raises_not_found(service: IncidentService):
    with pytest.raises(NotFoundError) as exc:
        await service.acknowledge(uuid.uuid4())

    assert exc.value.code == "incident_not_found"
