"""``PublicStatusService``: the anonymous status snapshot (ARCHITECTURE §10.3, ADR-14)."""

import json
import uuid
from collections.abc import Iterator
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from tests.conftest import FROZEN_START, FrozenClock

from pulseops.db.models import Incident, Monitor, ProbeRun
from pulseops.domain.enums import (
    IncidentStatus,
    MonitorStatus,
    ProbeOutcome,
    ProbeTrigger,
    SystemStatus,
)
from pulseops.repositories.probe_runs import UNION_BRANCHES
from pulseops.services.public_status import (
    PUBLIC_CHECKS,
    PublicStatusService,
    public_incident_title,
)
from pulseops.services.worker_heartbeat import WorkerHeartbeatService

type SessionFactory = async_sessionmaker[AsyncSession]

NOW = FROZEN_START
SECRET_URL = "https://internal-billing.corp.example.test/health?token=s3cr3t-query-token"


@pytest.fixture
def service(session_factory: SessionFactory, frozen_clock: FrozenClock) -> PublicStatusService:
    return PublicStatusService(session_factory, frozen_clock)


@pytest.fixture
async def live_worker(session_factory: SessionFactory, frozen_clock: FrozenClock) -> None:
    """A worker that reported just now."""
    await WorkerHeartbeatService(session_factory, frozen_clock).beat()


@pytest.fixture
def statements(engine: AsyncEngine) -> Iterator[list[str]]:
    """Every SQL statement sent to the database while the test runs."""
    seen: list[str] = []

    def record(*args: Any) -> None:  # noqa: ANN401 - SQLAlchemy event signature
        seen.append(args[2])

    event.listen(engine.sync_engine, "before_cursor_execute", record)
    yield seen
    event.remove(engine.sync_engine, "before_cursor_execute", record)


async def add_monitor(
    session_factory: SessionFactory,
    name: str,
    *,
    status: MonitorStatus = MonitorStatus.UP,
    enabled: bool = True,
    url: str = "https://example.test/health",
    keyword: str | None = None,
    checked_ago: timedelta = timedelta(0),
) -> Monitor:
    async with session_factory() as session, session.begin():
        monitor = Monitor(
            name=name,
            url=url,
            keyword=keyword,
            enabled=enabled,
            status=status,
            created_at=NOW - timedelta(days=30),
            updated_at=NOW - checked_ago,
        )
        session.add(monitor)
    return monitor


def run(
    monitor: Monitor,
    ago: timedelta,
    outcome: ProbeOutcome = ProbeOutcome.SUCCESS,
    trigger: ProbeTrigger = ProbeTrigger.SCHEDULED,
) -> ProbeRun:
    started_at = NOW - ago
    failed = outcome is not ProbeOutcome.SUCCESS
    return ProbeRun(
        monitor_id=monitor.id,
        trigger=trigger,
        started_at=started_at,
        finished_at=started_at + timedelta(milliseconds=4321),
        duration_ms=4321,
        outcome=outcome,
        status_code=503 if failed else 200,
        error_type="ConnectError" if failed else None,
        error_message=f"connection refused by {monitor.url}" if failed else None,
    )


def incident(monitor: Monitor, opened_ago: timedelta, *, resolved: bool = False) -> Incident:
    return Incident(
        monitor_id=monitor.id,
        title=f"{monitor.name} is down: ConnectError",
        status=IncidentStatus.RESOLVED if resolved else IncidentStatus.OPEN,
        opened_at=NOW - opened_ago,
        resolved_at=NOW - opened_ago / 2 if resolved else None,
        last_error=f"connection refused by {monitor.url}",
    )


async def seed(session_factory: SessionFactory, *rows: ProbeRun | Incident) -> None:
    async with session_factory() as session, session.begin():
        session.add_all(rows)


@pytest.mark.usefixtures("live_worker")
async def test_an_empty_installation_is_unknown_with_nothing_listed(
    service: PublicStatusService,
):
    snapshot = await service.snapshot()

    assert snapshot.status is SystemStatus.UNKNOWN
    assert snapshot.stale is False
    assert snapshot.generated_at == NOW
    assert snapshot.monitors == []
    assert snapshot.incidents == []


@pytest.mark.usefixtures("live_worker")
async def test_enabled_monitors_are_listed_by_name_and_paused_ones_are_left_out(
    service: PublicStatusService, session_factory: SessionFactory
):
    await add_monitor(session_factory, "web")
    await add_monitor(session_factory, "api", status=MonitorStatus.UNKNOWN)
    paused = await add_monitor(session_factory, "staging", status=MonitorStatus.DOWN, enabled=False)
    await seed(
        session_factory, run(paused, timedelta(minutes=1)), incident(paused, timedelta(hours=1))
    )

    snapshot = await service.snapshot()

    assert [(item.name, item.status) for item in snapshot.monitors] == [
        ("api", MonitorStatus.UNKNOWN),
        ("web", MonitorStatus.UP),
    ]
    # The paused monitor's open incident and its down status do not reach the page.
    assert snapshot.incidents == []
    assert snapshot.status is SystemStatus.OPERATIONAL


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        ((MonitorStatus.UP, MonitorStatus.DOWN), SystemStatus.DEGRADED),
        ((MonitorStatus.DOWN, MonitorStatus.UNKNOWN), SystemStatus.MAJOR_OUTAGE),
        ((MonitorStatus.UP, MonitorStatus.UNKNOWN), SystemStatus.OPERATIONAL),
        ((MonitorStatus.UNKNOWN, MonitorStatus.UNKNOWN), SystemStatus.UNKNOWN),
    ],
)
@pytest.mark.usefixtures("live_worker")
async def test_the_overall_status_comes_from_the_listed_monitors(
    service: PublicStatusService,
    session_factory: SessionFactory,
    statuses: tuple[MonitorStatus, ...],
    expected: SystemStatus,
):
    for index, status in enumerate(statuses):
        await add_monitor(session_factory, f"service-{index}", status=status)

    assert (await service.snapshot()).status is expected


@pytest.mark.parametrize("ever_reported", [True, False])
async def test_without_a_live_worker_up_monitors_are_stale_and_not_operational(
    service: PublicStatusService,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    ever_reported: bool,
):
    if ever_reported:
        await WorkerHeartbeatService(session_factory, frozen_clock).beat()
        frozen_clock.advance(61)
    await add_monitor(session_factory, "web")

    snapshot = await service.snapshot()

    assert snapshot.stale is True
    assert snapshot.status is SystemStatus.UNKNOWN
    # The last known state is still listed, and 61 s is not overdue for this monitor.
    assert [(item.status, item.overdue) for item in snapshot.monitors] == [
        (MonitorStatus.UP, False)
    ]


async def test_a_known_outage_stays_an_outage_without_a_live_worker(
    service: PublicStatusService, session_factory: SessionFactory
):
    await add_monitor(session_factory, "api", status=MonitorStatus.DOWN)
    await add_monitor(session_factory, "web")

    snapshot = await service.snapshot()

    assert snapshot.stale is True
    assert snapshot.status is SystemStatus.DEGRADED


@pytest.mark.usefixtures("live_worker")
async def test_one_overdue_monitor_is_enough_to_not_be_operational(
    service: PublicStatusService, session_factory: SessionFactory
):
    await add_monitor(session_factory, "api", checked_ago=timedelta(seconds=161))
    await add_monitor(session_factory, "web", checked_ago=timedelta(seconds=160))
    await add_monitor(session_factory, "paused", enabled=False, checked_ago=timedelta(days=9))

    snapshot = await service.snapshot()

    assert snapshot.stale is False
    assert snapshot.status is SystemStatus.UNKNOWN
    assert [(item.name, item.overdue) for item in snapshot.monitors] == [
        ("api", True),
        ("web", False),
    ]


async def test_uptime_counts_scheduled_runs_in_the_24h_and_7d_windows(
    service: PublicStatusService, session_factory: SessionFactory
):
    monitor = await add_monitor(session_factory, "web")
    await seed(
        session_factory,
        # Inside 24 h: 3 ok, 1 failed. The window is half-open: (start, end].
        run(monitor, timedelta(0)),
        run(monitor, timedelta(hours=1)),
        run(monitor, timedelta(hours=2), ProbeOutcome.TIMEOUT),
        run(monitor, timedelta(hours=23, minutes=59)),
        run(monitor, timedelta(hours=24)),  # exactly at the 24 h start: 7 d only
        # Inside 7 d only: 2 failed.
        run(monitor, timedelta(days=3), ProbeOutcome.FAILURE),
        run(monitor, timedelta(days=6), ProbeOutcome.ERROR),
        # Outside both windows, and manual runs anywhere, never count (§8.5, ADR-5).
        run(monitor, timedelta(days=7), ProbeOutcome.ERROR),
        run(monitor, timedelta(minutes=5), ProbeOutcome.ERROR, ProbeTrigger.MANUAL),
    )

    [item] = (await service.snapshot()).monitors

    assert item.uptime_24h == 75.0
    assert item.uptime_7d == round(100 * 4 / 7, 3)


async def test_a_monitor_without_scheduled_runs_has_null_uptime_and_no_checks(
    service: PublicStatusService, session_factory: SessionFactory
):
    monitor = await add_monitor(session_factory, "web", status=MonitorStatus.UNKNOWN)
    await seed(session_factory, run(monitor, timedelta(minutes=1), trigger=ProbeTrigger.MANUAL))

    [item] = (await service.snapshot()).monitors

    assert item.uptime_24h is None
    assert item.uptime_7d is None
    assert item.checks == []


async def test_checks_are_the_latest_thirty_scheduled_runs_oldest_first(
    service: PublicStatusService, session_factory: SessionFactory
):
    monitor = await add_monitor(session_factory, "web")
    other = await add_monitor(session_factory, "api")
    outcomes = [
        ProbeOutcome.SUCCESS,
        ProbeOutcome.FAILURE,
        ProbeOutcome.TIMEOUT,
        ProbeOutcome.ERROR,
    ]
    await seed(
        session_factory,
        *(run(monitor, timedelta(minutes=minute), outcomes[minute % 4]) for minute in range(40)),
        run(monitor, timedelta(seconds=10), trigger=ProbeTrigger.MANUAL),
        run(other, timedelta(minutes=3)),
    )

    snapshot = await service.snapshot()
    web = next(item for item in snapshot.monitors if item.name == "web")
    api = next(item for item in snapshot.monitors if item.name == "api")

    assert len(web.checks) == PUBLIC_CHECKS == 30
    assert [check.checked_at for check in web.checks] == [
        NOW - timedelta(minutes=minute) for minute in range(29, -1, -1)
    ]
    # Only success is "up"; failure, timeout and error are all "down" to the public.
    assert [check.status for check in web.checks[-4:]] == [
        MonitorStatus.DOWN,
        MonitorStatus.DOWN,
        MonitorStatus.DOWN,
        MonitorStatus.UP,
    ]
    assert [(check.status, check.checked_at) for check in api.checks] == [
        (MonitorStatus.UP, NOW - timedelta(minutes=3))
    ]


async def test_open_incidents_are_listed_newest_first_with_a_name_only_title(
    service: PublicStatusService, session_factory: SessionFactory
):
    api = await add_monitor(session_factory, "api", status=MonitorStatus.DOWN)
    web = await add_monitor(session_factory, "web", status=MonitorStatus.DOWN)
    await seed(
        session_factory,
        incident(api, timedelta(hours=3)),
        incident(web, timedelta(minutes=20)),
        incident(web, timedelta(days=2), resolved=True),
    )

    snapshot = await service.snapshot()

    assert [
        (item.monitor_name, item.status, item.opened_at, item.title) for item in snapshot.incidents
    ] == [
        ("web", IncidentStatus.OPEN, NOW - timedelta(minutes=20), "web is down"),
        ("api", IncidentStatus.OPEN, NOW - timedelta(hours=3), "api is down"),
    ]
    assert public_incident_title("api") == "api is down"
    assert snapshot.status is SystemStatus.MAJOR_OUTAGE


async def test_the_snapshot_never_carries_internal_detail(
    service: PublicStatusService, session_factory: SessionFactory
):
    monitor = await add_monitor(
        session_factory, "billing", status=MonitorStatus.DOWN, url=SECRET_URL, keyword="kw-secret"
    )
    await seed(
        session_factory,
        run(monitor, timedelta(minutes=2), ProbeOutcome.ERROR),
        run(monitor, timedelta(minutes=1), ProbeOutcome.FAILURE),
        incident(monitor, timedelta(minutes=30)),
    )

    snapshot = await service.snapshot()
    payload = snapshot.model_dump_json()

    for leak in (
        SECRET_URL,
        "internal-billing",
        "s3cr3t",
        "kw-secret",
        "ConnectError",
        "connection refused",
        "503",
        "4321",
        str(monitor.id),
    ):
        assert leak not in payload, leak
    body = json.loads(payload)
    assert set(body) == {"status", "stale", "generated_at", "monitors", "incidents"}
    assert set(body["monitors"][0]) == {
        "name",
        "status",
        "overdue",
        "uptime_24h",
        "uptime_7d",
        "checks",
    }
    assert {key for check in body["monitors"][0]["checks"] for key in check} == {
        "status",
        "checked_at",
    }
    assert set(body["incidents"][0]) == {"monitor_name", "status", "opened_at", "title"}


async def test_a_snapshot_runs_six_statements_whatever_the_number_of_monitors(
    service: PublicStatusService, session_factory: SessionFactory, statements: list[str]
):
    first = await add_monitor(session_factory, "service-0", status=MonitorStatus.DOWN)
    await seed(
        session_factory, run(first, timedelta(minutes=1)), incident(first, timedelta(hours=1))
    )
    statements.clear()
    await service.snapshot()
    with_one = [sql for sql in statements if sql.lstrip().upper().startswith("SELECT")]

    for index in range(1, 6):
        monitor = await add_monitor(session_factory, f"service-{index}")
        await seed(session_factory, run(monitor, timedelta(minutes=index)))
    statements.clear()
    snapshot = await service.snapshot()
    with_six = [sql for sql in statements if sql.lstrip().upper().startswith("SELECT")]

    assert len(snapshot.monitors) == 6
    assert len(with_one) == len(with_six) == 6
    # The statements read neither the URL nor the error columns.
    for sql in with_six:
        for column in (
            "url",
            "keyword",
            "error_message",
            "error_type",
            "last_error",
            "status_code",
        ):
            assert f".{column}" not in sql, (column, sql)


@pytest.mark.usefixtures("live_worker")
async def test_more_than_500_monitors_are_answered_in_full(
    service: PublicStatusService, session_factory: SessionFactory, statements: list[str]
):
    # SQLite refuses a compound SELECT of more than 500 terms ("too many terms").
    assert UNION_BRANCHES == 500
    monitors = [
        Monitor(
            id=uuid.uuid4(),
            name=f"service-{index:03}",
            url="https://example.test/health",
            status=MonitorStatus.UP,
            created_at=NOW - timedelta(days=30),
            updated_at=NOW,
        )
        for index in range(UNION_BRANCHES + 1)
    ]
    # The listing is by name, so the last monitor is alone in the second chunk.
    first, last = monitors[0], monitors[-1]
    last.status = MonitorStatus.DOWN
    async with session_factory() as session, session.begin():
        session.add_all(monitors)
        await session.flush()
        session.add_all(run(monitor, timedelta(minutes=1)) for monitor in monitors[1:-1])
        # More runs than a heartbeat shows, on both sides of the chunk boundary.
        session.add_all(run(first, timedelta(minutes=n)) for n in range(1, PUBLIC_CHECKS + 6))
        session.add_all(
            run(last, timedelta(minutes=n), ProbeOutcome.FAILURE)
            for n in range(1, PUBLIC_CHECKS + 6)
        )
        session.add(incident(last, timedelta(minutes=35)))
    statements.clear()

    snapshot = await service.snapshot()

    assert snapshot.status is SystemStatus.DEGRADED
    assert [(item.name, item.status) for item in snapshot.monitors] == [
        (monitor.name, monitor.status) for monitor in monitors
    ]
    assert [item.monitor_name for item in snapshot.incidents] == [last.name]
    newest_first = [NOW - timedelta(minutes=n) for n in range(1, PUBLIC_CHECKS + 1)]
    for item, status, uptime in (
        (snapshot.monitors[0], "up", 100.0),
        (snapshot.monitors[-1], "down", 0.0),
    ):
        assert [check.checked_at for check in item.checks] == newest_first[::-1]
        assert {check.status for check in item.checks} == {status}
        assert (item.uptime_24h, item.uptime_7d) == (uptime, uptime)
    for item in snapshot.monitors[1:-1]:
        assert [(check.status, check.checked_at) for check in item.checks] == [
            ("up", NOW - timedelta(minutes=1))
        ]
        assert item.uptime_24h == 100.0
    # The six statements of any snapshot, and one more for the second chunk.
    assert len([sql for sql in statements if sql.lstrip().upper().startswith("SELECT")]) == 7


async def test_with_no_enabled_monitor_only_the_worker_and_monitor_queries_run(
    service: PublicStatusService, session_factory: SessionFactory, statements: list[str]
):
    await add_monitor(session_factory, "paused", enabled=False)
    statements.clear()

    await service.snapshot()

    assert len([sql for sql in statements if sql.lstrip().upper().startswith("SELECT")]) == 2
