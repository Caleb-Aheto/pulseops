"""``OverviewService``: the same numbers as ``UptimeService``, in four statements (ADR-17)."""

import random
import uuid
from collections.abc import Iterator, Sequence
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from tests.conftest import FROZEN_START, FrozenClock

from pulseops.core.errors import DomainValidationError
from pulseops.db.models import Monitor, ProbeRun
from pulseops.domain.enums import ProbeOutcome, ProbeTrigger, UptimeWindow
from pulseops.domain.stats import WINDOW_DURATIONS
from pulseops.schemas.overview import MonitorOverview, OverviewRun
from pulseops.services.monitors import MonitorService
from pulseops.services.overview import RECENT_RUNS, OverviewService
from pulseops.services.uptime import UptimeService

type SessionFactory = async_sessionmaker[AsyncSession]

NOW = FROZEN_START
SECOND = timedelta(seconds=1)


@pytest.fixture
def service(session_factory: SessionFactory, frozen_clock: FrozenClock) -> OverviewService:
    return OverviewService(session_factory, frozen_clock)


@pytest.fixture
def uptimes(session_factory: SessionFactory, frozen_clock: FrozenClock) -> UptimeService:
    return UptimeService(session_factory, frozen_clock)


@pytest.fixture
def statements(engine: AsyncEngine) -> Iterator[list[str]]:
    """Every SQL statement sent to the database while the test runs."""
    seen: list[str] = []

    def record(*args: Any) -> None:  # noqa: ANN401 - SQLAlchemy event signature
        seen.append(args[2])

    event.listen(engine.sync_engine, "before_cursor_execute", record)
    yield seen
    event.remove(engine.sync_engine, "before_cursor_execute", record)


def _run(
    ago: timedelta,
    duration_ms: int = 100,
    outcome: ProbeOutcome = ProbeOutcome.SUCCESS,
    trigger: ProbeTrigger = ProbeTrigger.SCHEDULED,
) -> ProbeRun:
    started_at = NOW - ago
    failed = outcome is not ProbeOutcome.SUCCESS
    return ProbeRun(
        trigger=trigger,
        started_at=started_at,
        finished_at=started_at + timedelta(milliseconds=duration_ms),
        duration_ms=duration_ms,
        outcome=outcome,
        status_code=None if failed else 200,
        error_type="ConnectError" if failed else None,
        error_message="connection refused by 10.0.0.5" if failed else None,
    )


async def _add(session_factory: SessionFactory, name: str, runs: Sequence[ProbeRun] = ()) -> None:
    async with session_factory() as session, session.begin():
        monitor = Monitor(
            name=name,
            url=f"https://{name}.example.test/health",
            created_at=NOW - timedelta(days=60),
            updated_at=NOW,
        )
        session.add(monitor)
        await session.flush()
        for run in runs:
            run.monitor_id = monitor.id
        session.add_all(runs)


async def _by_name(
    service: OverviewService, window: UptimeWindow = UptimeWindow.ONE_DAY
) -> dict[str, MonitorOverview]:
    page = await service.read(window, limit=200)
    return {item.monitor.name: item for item in page.items}


# --- parity with UptimeService (§8.5) ---------------------------------------------------------


def _successes(*durations: int) -> list[ProbeRun]:
    """One successful run per duration, a second apart, all inside every window."""
    return [_run(SECOND * (index + 1), duration) for index, duration in enumerate(durations)]


def _spread(seed: int, count: int) -> list[ProbeRun]:
    """Random runs over 31 days: few distinct durations, so many ties, and some failures."""
    rng = random.Random(seed)
    outcomes = [ProbeOutcome.SUCCESS] * 6 + [ProbeOutcome.FAILURE, ProbeOutcome.TIMEOUT]
    spans = [duration.total_seconds() for duration in WINDOW_DURATIONS.values()]
    spans.append(timedelta(days=31).total_seconds())
    return [
        _run(
            timedelta(seconds=rng.uniform(0, rng.choice(spans))),
            rng.choice([rng.randint(0, 12), rng.randint(0, 30_000)]),
            rng.choice(outcomes),
            rng.choices([ProbeTrigger.SCHEDULED, ProbeTrigger.MANUAL], [9, 1])[0],
        )
        for _ in range(count)
    ]


def _histories() -> dict[str, list[ProbeRun]]:
    down = ProbeOutcome.FAILURE
    boundaries = [
        run
        for index, duration in enumerate(WINDOW_DURATIONS.values())
        for run in (
            _run(duration, 1000 + index),  # exactly at the start: outside
            _run(duration - SECOND, 10 + index),  # just inside
        )
    ]
    return {
        "never-checked": [],
        "one-run": _successes(42),
        "two-runs": _successes(300, 10),
        "three-runs": _successes(30, 10, 20),
        "all-tied": _successes(*[7] * 10),
        "ties-at-the-ranks": _successes(*[10] * 10, *[20] * 9, 30),
        "even-count": _successes(*range(1, 101)),
        "odd-count": _successes(*range(1, 102)),
        "zero-ms": _successes(0, 0, 5),
        "one-failure": [_run(SECOND, 5, down)],
        "no-successes": [_run(SECOND * (n + 1), n, ProbeOutcome.TIMEOUT) for n in range(5)],
        "slow-failures": [*_successes(10, 20), _run(SECOND * 9, 30_000, down)],
        "failure-tied-with-a-success": [*_successes(10, 20), _run(SECOND * 9, 20, down)],
        "manual-only": [_run(SECOND, 5, trigger=ProbeTrigger.MANUAL)],
        "started-now": [_run(timedelta(0), 11)],
        "window-boundaries": boundaries,
        "only-older-than-30d": [_run(timedelta(days=31), 5)],
        "mixed-1": _spread(1, 400),
        "mixed-2": _spread(2, 251),
    }


@pytest.mark.parametrize("window", list(UptimeWindow))
async def test_uptime_and_percentiles_equal_uptime_service_in_every_window(
    service: OverviewService,
    uptimes: UptimeService,
    session_factory: SessionFactory,
    window: UptimeWindow,
):
    histories = _histories()
    for name, runs in histories.items():
        await _add(session_factory, name, runs)

    overview = await _by_name(service, window)

    assert set(overview) == set(histories)
    for name, item in overview.items():
        expected = await uptimes.summarize(item.monitor.id, window)
        assert item.uptime.model_dump() == expected.model_dump(
            include={"total_probes", "successful_probes", "uptime_pct", "latency_ms"}
        ), name
    # The comparison is not between two empty answers.
    assert overview["mixed-1"].uptime.latency_ms is not None
    assert overview["no-successes"].uptime.latency_ms is None
    assert overview["never-checked"].uptime.uptime_pct is None


# --- recent runs ------------------------------------------------------------------------------


async def test_recent_runs_are_the_latest_thirty_of_any_trigger_newest_first(
    service: OverviewService, session_factory: SessionFactory
):
    runs = [
        _run(timedelta(days=n), n, trigger=ProbeTrigger.MANUAL if n % 2 else ProbeTrigger.SCHEDULED)
        for n in range(1, RECENT_RUNS + 6)
    ]
    await _add(session_factory, "edge", runs)
    await _add(session_factory, "new")

    overview = await _by_name(service, UptimeWindow.ONE_HOUR)

    # Whatever the window: they feed the heartbeat bar, not the statistics.
    assert [run.duration_ms for run in overview["edge"].recent_runs] == list(range(1, 31))
    assert {run.trigger for run in overview["edge"].recent_runs} == set(ProbeTrigger)
    assert overview["new"].recent_runs == []


async def test_a_recent_run_names_the_error_type_but_never_its_message(
    service: OverviewService, session_factory: SessionFactory
):
    await _add(session_factory, "edge", [_run(SECOND, 5, ProbeOutcome.FAILURE)])

    page = await service.read()

    [run] = page.items[0].recent_runs
    assert (run.error_type, run.status_code) == ("ConnectError", None)
    assert "error_message" not in OverviewRun.model_fields
    assert "10.0.0.5" not in page.model_dump_json()


# --- monitors, paging and cost ----------------------------------------------------------------


async def test_monitors_read_as_the_monitor_service_reads_them(
    service: OverviewService, session_factory: SessionFactory, frozen_clock: FrozenClock
):
    for name in ("bravo", "alpha"):
        await _add(session_factory, name)
    frozen_clock.advance(3600)  # no check for an hour: overdue (§8.7)

    page = await service.read(UptimeWindow.SEVEN_DAYS)

    listed = await MonitorService(session_factory, frozen_clock).list()
    assert [item.monitor for item in page.items] == listed.items
    assert [item.monitor.name for item in page.items] == ["alpha", "bravo"]
    assert all(item.monitor.overdue for item in page.items)
    assert page.window is UptimeWindow.SEVEN_DAYS
    assert (page.start, page.end) == (frozen_clock.now() - timedelta(days=7), frozen_clock.now())


async def test_pages_cover_every_monitor_once(
    service: OverviewService, session_factory: SessionFactory
):
    for name in ("a", "b", "c"):
        await _add(session_factory, name, _successes(5))

    pages = [await service.read(limit=2, offset=offset) for offset in (0, 2, 4)]

    assert [[item.monitor.name for item in page.items] for page in pages] == [["a", "b"], ["c"], []]
    assert {(page.total, page.limit) for page in pages} == {(3, 2)}
    assert [page.offset for page in pages] == [0, 2, 4]


@pytest.mark.parametrize("count", [1, 50])
async def test_a_page_runs_four_statements_whatever_the_number_of_monitors(
    service: OverviewService, session_factory: SessionFactory, statements: list[str], count: int
):
    for index in range(count):
        await _add(session_factory, f"monitor-{index:02}", _successes(5, 6))
    statements.clear()

    page = await service.read(limit=200)

    assert len(page.items) == count
    assert len(statements) == 4
    # No statement asks for an error text it would then have to drop.
    assert not [statement for statement in statements if "error_message" in statement]


async def test_a_full_page_of_200_monitors_is_one_valid_statement(
    service: OverviewService, session_factory: SessionFactory
):
    async with session_factory() as session, session.begin():
        ids = [uuid.uuid4() for _ in range(200)]
        session.add_all(
            Monitor(id=id_, name=f"m-{index:03}", url="https://m.example.test/", updated_at=NOW)
            for index, id_ in enumerate(ids)
        )
        await session.flush()
        for id_ in ids:
            run = _run(SECOND, 5)
            run.monitor_id = id_
            session.add(run)

    page = await service.read(limit=200)

    assert len(page.items) == 200
    assert all(len(item.recent_runs) == 1 for item in page.items)


async def test_without_monitors_no_history_is_read(service: OverviewService, statements: list[str]):
    page = await service.read()

    assert (page.items, page.total) == ([], 0)
    assert not [statement for statement in statements if "probe_runs" in statement]


@pytest.mark.parametrize(("limit", "offset"), [(0, 0), (201, 0), (1, -1)])
async def test_read_rejects_bad_paging(service: OverviewService, limit: int, offset: int):
    with pytest.raises(DomainValidationError):
        await service.read(limit=limit, offset=offset)
