"""``UptimeService``: uptime, latency and downtime telemetry (ARCHITECTURE §8.5, §10 row 12)."""

import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from tests.conftest import FROZEN_START, FrozenClock

from pulseops.core.errors import DomainValidationError, NotFoundError
from pulseops.db.models import Incident, Monitor, ProbeRun
from pulseops.domain.enums import IncidentStatus, ProbeOutcome, ProbeTrigger, UptimeWindow
from pulseops.schemas.probes import LatencyPercentiles
from pulseops.services.uptime import UptimeService

type SessionFactory = async_sessionmaker[AsyncSession]

NOW = FROZEN_START


@pytest.fixture
def service(session_factory: SessionFactory, frozen_clock: FrozenClock) -> UptimeService:
    return UptimeService(session_factory, frozen_clock)


@pytest.fixture
async def monitor(session_factory: SessionFactory) -> Monitor:
    async with session_factory() as session, session.begin():
        monitor = Monitor(
            name="payments-api",
            url="https://payments-api.example.test/health",
            created_at=NOW - timedelta(days=60),
            updated_at=NOW - timedelta(days=60),
        )
        session.add(monitor)
    return monitor


def _run(
    monitor: Monitor,
    ago: timedelta,
    *,
    duration_ms: int = 100,
    outcome: ProbeOutcome = ProbeOutcome.SUCCESS,
    trigger: ProbeTrigger = ProbeTrigger.SCHEDULED,
) -> ProbeRun:
    started_at = NOW - ago
    return ProbeRun(
        monitor_id=monitor.id,
        trigger=trigger,
        started_at=started_at,
        finished_at=started_at + timedelta(milliseconds=duration_ms),
        duration_ms=duration_ms,
        outcome=outcome,
        status_code=200 if outcome is ProbeOutcome.SUCCESS else None,
        error_type=None if outcome is ProbeOutcome.SUCCESS else outcome.value,
    )


def _incident(monitor: Monitor, opened_ago: timedelta, resolved_ago: timedelta | None) -> Incident:
    resolved = resolved_ago is not None
    return Incident(
        monitor_id=monitor.id,
        title=f"{monitor.name} is down: timeout",
        status=IncidentStatus.RESOLVED if resolved else IncidentStatus.OPEN,
        opened_at=NOW - opened_ago,
        resolved_at=NOW - resolved_ago if resolved_ago is not None else None,
    )


async def _seed(session_factory: SessionFactory, *rows: ProbeRun | Incident) -> None:
    async with session_factory() as session, session.begin():
        session.add_all(rows)


@pytest.fixture
def statements(engine: AsyncEngine) -> Iterator[list[str]]:
    """Every SQL statement sent to the database while the test runs."""
    seen: list[str] = []

    def record(*args: Any) -> None:  # noqa: ANN401 - SQLAlchemy event signature
        seen.append(args[2])

    event.listen(engine.sync_engine, "before_cursor_execute", record)
    yield seen
    event.remove(engine.sync_engine, "before_cursor_execute", record)


# --- empty history and window bounds -------------------------------------------------------


async def test_summary_without_history_has_null_uptime_and_latency(
    service: UptimeService, monitor: Monitor
):
    summary = await service.summarize(monitor.id)

    assert summary.monitor_id == monitor.id
    assert summary.window is UptimeWindow.ONE_DAY
    assert (summary.start, summary.end) == (NOW - timedelta(hours=24), NOW)
    assert summary.total_probes == 0
    assert summary.successful_probes == 0
    assert summary.uptime_pct is None
    assert summary.latency_ms is None
    assert summary.incident_count == 0
    assert summary.downtime_seconds == 0.0


@pytest.mark.parametrize(
    ("window", "expected_total"),
    [
        (UptimeWindow.ONE_HOUR, 1),
        (UptimeWindow.ONE_DAY, 2),
        (UptimeWindow.SEVEN_DAYS, 3),
        (UptimeWindow.THIRTY_DAYS, 4),
    ],
)
async def test_each_window_counts_only_runs_inside_it(
    service: UptimeService,
    monitor: Monitor,
    session_factory: SessionFactory,
    window: UptimeWindow,
    expected_total: int,
):
    await _seed(
        session_factory,
        _run(monitor, timedelta(minutes=30)),
        _run(monitor, timedelta(hours=12)),
        _run(monitor, timedelta(days=3)),
        _run(monitor, timedelta(days=20)),
        _run(monitor, timedelta(days=45)),
    )

    summary = await service.summarize(monitor.id, window)

    assert summary.window is window
    assert summary.total_probes == expected_total


async def test_window_excludes_a_run_exactly_at_start_and_includes_one_exactly_at_now(
    service: UptimeService, monitor: Monitor, session_factory: SessionFactory
):
    await _seed(
        session_factory,
        _run(monitor, timedelta(hours=1), outcome=ProbeOutcome.FAILURE),
        _run(monitor, timedelta(0)),
    )

    summary = await service.summarize(monitor.id, UptimeWindow.ONE_HOUR)

    assert (summary.total_probes, summary.successful_probes) == (1, 1)


async def test_window_ends_at_the_clocks_now(
    service: UptimeService,
    monitor: Monitor,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
):
    await _seed(session_factory, _run(monitor, timedelta(minutes=30)))
    frozen_clock.advance(3600)

    summary = await service.summarize(monitor.id, UptimeWindow.ONE_HOUR)

    assert summary.end == NOW + timedelta(hours=1)
    assert summary.total_probes == 0


# --- uptime and latency --------------------------------------------------------------------


async def test_uptime_pct_is_rounded_to_three_decimal_places(
    service: UptimeService, monitor: Monitor, session_factory: SessionFactory
):
    await _seed(
        session_factory,
        _run(monitor, timedelta(minutes=1)),
        _run(monitor, timedelta(minutes=2)),
        _run(monitor, timedelta(minutes=3), outcome=ProbeOutcome.ERROR),
    )

    summary = await service.summarize(monitor.id)

    assert (summary.total_probes, summary.successful_probes) == (3, 2)
    assert summary.uptime_pct == 66.667


async def test_manual_runs_are_excluded_from_total_probes_and_latency(
    service: UptimeService, monitor: Monitor, session_factory: SessionFactory
):
    await _seed(
        session_factory,
        *(_run(monitor, timedelta(minutes=m), duration_ms=d) for m, d in [(1, 100), (2, 200)]),
        _run(monitor, timedelta(minutes=3), duration_ms=9_000, trigger=ProbeTrigger.MANUAL),
        _run(
            monitor,
            timedelta(minutes=4),
            outcome=ProbeOutcome.FAILURE,
            trigger=ProbeTrigger.MANUAL,
        ),
    )

    summary = await service.summarize(monitor.id)

    assert summary.total_probes == 2
    assert summary.successful_probes == 2
    assert summary.uptime_pct == 100.0
    assert summary.latency_ms == LatencyPercentiles(p50=100, p95=200, p99=200)


async def test_only_manual_runs_leave_uptime_and_latency_null(
    service: UptimeService, monitor: Monitor, session_factory: SessionFactory
):
    await _seed(session_factory, _run(monitor, timedelta(minutes=1), trigger=ProbeTrigger.MANUAL))

    summary = await service.summarize(monitor.id)

    assert summary.total_probes == 0
    assert summary.uptime_pct is None
    assert summary.latency_ms is None


async def test_latency_percentiles_use_successful_runs_only(
    service: UptimeService, monitor: Monitor, session_factory: SessionFactory
):
    successes = [_run(monitor, timedelta(minutes=m), duration_ms=m) for m in range(1, 101)]
    slow_failures = [
        _run(monitor, timedelta(minutes=200 + i), duration_ms=10_000, outcome=outcome)
        for i, outcome in enumerate([ProbeOutcome.TIMEOUT, ProbeOutcome.FAILURE] * 5)
    ]
    await _seed(session_factory, *successes, *slow_failures)

    summary = await service.summarize(monitor.id)

    assert (summary.total_probes, summary.successful_probes) == (110, 100)
    assert summary.uptime_pct == 90.909
    assert summary.latency_ms == LatencyPercentiles(p50=50, p95=95, p99=99)


async def test_latency_is_null_when_every_run_failed(
    service: UptimeService, monitor: Monitor, session_factory: SessionFactory
):
    await _seed(
        session_factory,
        _run(monitor, timedelta(minutes=1), outcome=ProbeOutcome.TIMEOUT, duration_ms=10_000),
    )

    summary = await service.summarize(monitor.id)

    assert summary.uptime_pct == 0.0
    assert summary.latency_ms is None


# --- downtime and incidents ----------------------------------------------------------------

DAY = timedelta(hours=24)


@pytest.mark.parametrize(
    ("opened_ago", "resolved_ago", "expected_downtime"),
    [
        pytest.param(timedelta(hours=30), timedelta(hours=23), 3_600.0, id="opened-before-window"),
        pytest.param(timedelta(hours=2), None, 7_200.0, id="still-open-counts-to-now"),
        pytest.param(timedelta(hours=40), None, 86_400.0, id="open-across-whole-window"),
        pytest.param(timedelta(hours=5), timedelta(hours=4, minutes=30), 1_800.0, id="inside"),
        pytest.param(timedelta(hours=5, seconds=0.25), timedelta(hours=5), 0.25, id="sub-second"),
    ],
)
async def test_downtime_is_clipped_to_the_window(
    service: UptimeService,
    monitor: Monitor,
    session_factory: SessionFactory,
    opened_ago: timedelta,
    resolved_ago: timedelta | None,
    expected_downtime: float,
):
    await _seed(session_factory, _incident(monitor, opened_ago, resolved_ago))

    summary = await service.summarize(monitor.id, UptimeWindow.ONE_DAY)

    assert summary.incident_count == 1
    assert summary.downtime_seconds == expected_downtime


async def test_downtime_sums_overlapping_incidents_and_ignores_the_rest(
    service: UptimeService, monitor: Monitor, session_factory: SessionFactory
):
    other = uuid.uuid4()
    async with session_factory() as session, session.begin():
        session.add(Monitor(id=other, name="other", url="https://other.example.test/health"))
    await _seed(
        session_factory,
        _incident(monitor, timedelta(hours=48), timedelta(hours=25)),  # before the window
        _incident(monitor, timedelta(hours=30), timedelta(hours=23)),  # clipped: 1 h
        _incident(monitor, timedelta(hours=5), timedelta(hours=4, minutes=30)),  # inside: 30 min
        _incident(monitor, timedelta(minutes=10), None),  # open: 10 min
        Incident(
            monitor_id=other,
            title="other is down",
            opened_at=NOW - timedelta(hours=3),
        ),
    )

    summary = await service.summarize(monitor.id, UptimeWindow.ONE_DAY)

    assert summary.incident_count == 3
    assert summary.downtime_seconds == 3_600.0 + 1_800.0 + 600.0


async def test_an_incident_opened_now_counts_with_zero_downtime(
    service: UptimeService, monitor: Monitor, session_factory: SessionFactory
):
    await _seed(session_factory, _incident(monitor, timedelta(0), None))

    summary = await service.summarize(monitor.id)

    assert (summary.incident_count, summary.downtime_seconds) == (1, 0.0)


async def test_an_incident_resolved_exactly_at_window_start_is_not_counted(
    service: UptimeService, monitor: Monitor, session_factory: SessionFactory
):
    await _seed(session_factory, _incident(monitor, timedelta(hours=2), timedelta(hours=1)))

    summary = await service.summarize(monitor.id, UptimeWindow.ONE_HOUR)

    assert (summary.incident_count, summary.downtime_seconds) == (0, 0.0)


# --- errors and query budget ---------------------------------------------------------------


async def test_summarize_an_unknown_monitor_raises_not_found(service: UptimeService):
    with pytest.raises(NotFoundError) as caught:
        await service.summarize(uuid.uuid4())

    assert caught.value.code == "monitor_not_found"


async def test_summarize_issues_at_most_three_statements_whatever_the_history(
    service: UptimeService,
    monitor: Monitor,
    session_factory: SessionFactory,
    statements: list[str],
):
    await _seed(
        session_factory,
        *(_run(monitor, timedelta(minutes=m), duration_ms=m) for m in range(1, 301)),
        *(
            _run(monitor, timedelta(minutes=m), trigger=ProbeTrigger.MANUAL)
            for m in range(301, 321)
        ),
        *(
            _incident(monitor, timedelta(hours=h, minutes=30), timedelta(hours=h))
            for h in range(1, 20)
        ),
        _incident(monitor, timedelta(minutes=5), None),
    )
    statements.clear()

    summary = await service.summarize(monitor.id)

    assert summary.total_probes == 300
    assert summary.incident_count == 20
    assert len(statements) <= 3, statements


async def test_summarize_of_an_unknown_monitor_stops_after_one_statement(
    service: UptimeService, statements: list[str]
):
    with pytest.raises(NotFoundError):
        await service.summarize(uuid.uuid4())

    assert len(statements) == 1


# --- latest runs ---------------------------------------------------------------------------


async def test_latest_runs_returns_ten_runs_of_any_trigger_newest_first(
    service: UptimeService, monitor: Monitor, session_factory: SessionFactory
):
    await _seed(
        session_factory,
        *(_run(monitor, timedelta(minutes=m)) for m in range(1, 13)),
        _run(monitor, timedelta(seconds=30), trigger=ProbeTrigger.MANUAL),
    )

    runs = await service.latest_runs(monitor.id)

    assert len(runs) == 10
    assert runs[0].trigger is ProbeTrigger.MANUAL
    started: list[datetime] = [run.started_at for run in runs]
    assert started == sorted(started, reverse=True)
    assert started[-1] == NOW - timedelta(minutes=9)


async def test_latest_runs_honours_the_limit(
    service: UptimeService, monitor: Monitor, session_factory: SessionFactory
):
    await _seed(session_factory, *(_run(monitor, timedelta(minutes=m)) for m in range(1, 4)))

    assert [run.started_at for run in await service.latest_runs(monitor.id, 2)] == [
        NOW - timedelta(minutes=1),
        NOW - timedelta(minutes=2),
    ]


async def test_latest_runs_without_history_is_empty(service: UptimeService, monitor: Monitor):
    assert await service.latest_runs(monitor.id) == []


@pytest.mark.parametrize("limit", [0, -1, 201])
async def test_latest_runs_rejects_an_out_of_range_limit(
    service: UptimeService, monitor: Monitor, limit: int
):
    with pytest.raises(DomainValidationError, match="limit must be between 1 and 200"):
        await service.latest_runs(monitor.id, limit)


async def test_latest_runs_of_an_unknown_monitor_raises_not_found(service: UptimeService):
    with pytest.raises(NotFoundError):
        await service.latest_runs(uuid.uuid4())


# --- list_runs: probe history (§10 row 11) ----------------------------------------------------


async def test_list_runs_returns_a_page_of_runs_newest_first(
    service: UptimeService, session_factory: SessionFactory, monitor: Monitor
):
    await _seed(
        session_factory,
        _run(monitor, timedelta(minutes=2)),
        _run(monitor, timedelta(minutes=1), trigger=ProbeTrigger.MANUAL),
        _run(monitor, timedelta(0), outcome=ProbeOutcome.FAILURE),
    )

    page = await service.list_runs(monitor.id, limit=2)

    assert (page.total, page.limit, page.offset) == (3, 2, 0)
    assert [run.started_at for run in page.items] == [NOW, NOW - timedelta(minutes=1)]


async def test_list_runs_applies_every_filter(
    service: UptimeService, session_factory: SessionFactory, monitor: Monitor
):
    await _seed(
        session_factory,
        _run(monitor, timedelta(minutes=3), outcome=ProbeOutcome.FAILURE),
        _run(monitor, timedelta(minutes=2), outcome=ProbeOutcome.FAILURE),
        _run(monitor, timedelta(minutes=1), outcome=ProbeOutcome.SUCCESS),
        _run(monitor, timedelta(0), outcome=ProbeOutcome.FAILURE, trigger=ProbeTrigger.MANUAL),
    )

    page = await service.list_runs(
        monitor.id,
        since=NOW - timedelta(minutes=2),
        until=NOW + timedelta(minutes=1),
        outcome=ProbeOutcome.FAILURE,
        trigger=ProbeTrigger.SCHEDULED,
    )

    assert page.total == 1
    assert page.items[0].started_at == NOW - timedelta(minutes=2)


async def test_list_runs_of_an_unknown_monitor_raises_not_found(service: UptimeService):
    with pytest.raises(NotFoundError) as exc_info:
        await service.list_runs(uuid.uuid4())

    assert exc_info.value.code == "monitor_not_found"


@pytest.mark.parametrize(
    "arguments",
    [
        pytest.param({"limit": 0}, id="limit-too-small"),
        pytest.param({"limit": 201}, id="limit-too-large"),
        pytest.param({"offset": -1}, id="negative-offset"),
        pytest.param({"since": datetime(2026, 1, 1)}, id="naive-since"),  # noqa: DTZ001 - the point
        pytest.param({"until": datetime(2026, 1, 1)}, id="naive-until"),  # noqa: DTZ001 - the point
        pytest.param({"since": NOW, "until": NOW - timedelta(seconds=1)}, id="since-after-until"),
    ],
)
async def test_list_runs_rejects_invalid_arguments(
    service: UptimeService, monitor: Monitor, arguments: dict[str, Any]
):
    with pytest.raises(DomainValidationError):
        await service.list_runs(monitor.id, **arguments)
