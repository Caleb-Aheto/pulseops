"""Tests for ``MonitorService`` on a real database with a frozen clock (ARCHITECTURE §10, §11)."""

import uuid
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from tests.conftest import FROZEN_START, FrozenClock

from pulseops.core.config import Settings
from pulseops.core.errors import (
    ConflictError,
    DatabaseUnavailableError,
    DomainValidationError,
    NotFoundError,
)
from pulseops.db.engine import create_engine, create_session_factory
from pulseops.db.models import Monitor
from pulseops.domain.enums import HttpMethod, MonitorStatus
from pulseops.repositories.monitors import MonitorRepository
from pulseops.schemas.monitors import MonitorCreate, MonitorRead, MonitorUpdate
from pulseops.services.monitors import MonitorSchedule, MonitorService

RUNTIME_STATE = (
    "status",
    "consecutive_failures",
    "consecutive_successes",
    "last_probe_at",
    "last_status_change_at",
)

type SessionFactory = async_sessionmaker[AsyncSession]


@pytest.fixture
def service(session_factory: SessionFactory, frozen_clock: FrozenClock) -> MonitorService:
    return MonitorService(session_factory, frozen_clock)


def _create(name: str = "payments-api", **values: object) -> MonitorCreate:
    return MonitorCreate.model_validate(
        {"name": name, "url": f"https://{name}.example.test/health"} | values
    )


async def _set_runtime_state(session_factory: SessionFactory, monitor_id: uuid.UUID) -> None:
    """Write runtime state the way the probe pipeline would, outside MonitorService."""
    async with session_factory() as session, session.begin():
        await session.execute(
            update(Monitor)
            .where(Monitor.id == monitor_id)
            .values(
                status=MonitorStatus.DOWN,
                consecutive_failures=4,
                consecutive_successes=0,
                last_probe_at=FROZEN_START - timedelta(seconds=30),
                last_status_change_at=FROZEN_START - timedelta(minutes=5),
            )
        )


def _runtime_state(monitor: MonitorRead) -> dict[str, object]:
    return monitor.model_dump(include=set(RUNTIME_STATE))


# --- create ------------------------------------------------------------------------------


async def test_create_persists_the_configuration_with_clock_timestamps(service: MonitorService):
    created = await service.create(
        _create(expected_status_codes=[200, 204], keyword="ok", interval_seconds=30)
    )

    assert created.name == "payments-api"
    assert created.expected_status_codes == [200, 204]
    assert created.keyword == "ok"
    assert created.interval_seconds == 30
    assert created.status is MonitorStatus.UNKNOWN
    assert (created.consecutive_failures, created.consecutive_successes) == (0, 0)
    assert created.created_at == created.updated_at == FROZEN_START
    assert await service.get(created.id) == created


async def test_create_with_a_taken_name_raises_monitor_name_taken(service: MonitorService):
    await service.create(_create())

    with pytest.raises(ConflictError) as exc:
        await service.create(_create())

    assert exc.value.code == "monitor_name_taken"
    assert exc.value.exit_code == 4
    assert "payments-api" in exc.value.detail


async def test_create_falls_back_to_the_unique_constraint_when_a_writer_wins_the_race(
    service: MonitorService, monkeypatch: pytest.MonkeyPatch
):
    await service.create(_create())

    async def _no_existing_monitor(self: MonitorRepository, name: str) -> None:
        return None  # the concurrent insert is not visible to the pre-check

    monkeypatch.setattr(MonitorRepository, "get_by_name", _no_existing_monitor)

    with pytest.raises(ConflictError) as exc:
        await service.create(_create())

    assert exc.value.code == "monitor_name_taken"


# --- get / get_by_name -------------------------------------------------------------------


async def test_get_and_get_by_name_return_the_same_monitor(service: MonitorService):
    created = await service.create(_create())

    assert await service.get_by_name("payments-api") == await service.get(created.id) == created


async def test_get_an_unknown_id_raises_monitor_not_found(service: MonitorService):
    with pytest.raises(NotFoundError) as exc:
        await service.get(uuid.uuid4())

    assert exc.value.code == "monitor_not_found"
    assert exc.value.exit_code == 3


async def test_get_by_name_unknown_raises_monitor_not_found(service: MonitorService):
    with pytest.raises(NotFoundError) as exc:
        await service.get_by_name("nope")

    assert exc.value.code == "monitor_not_found"
    assert exc.value.detail == "Monitor 'nope' not found."


# --- list ---------------------------------------------------------------------------------


async def test_list_returns_a_page_ordered_by_name(service: MonitorService):
    for name in ("charlie", "alpha", "bravo"):
        await service.create(_create(name))

    page = await service.list(limit=2, offset=0)

    assert [monitor.name for monitor in page.items] == ["alpha", "bravo"]
    assert (page.total, page.limit, page.offset) == (3, 2, 0)


async def test_list_filters_by_enabled_and_status(
    service: MonitorService, session_factory: SessionFactory
):
    alpha = await service.create(_create("alpha"))
    await service.create(_create("bravo", enabled=False))
    await _set_runtime_state(session_factory, alpha.id)

    paused = await service.list(enabled=False)
    down = await service.list(status=MonitorStatus.DOWN)

    assert [monitor.name for monitor in paused.items] == ["bravo"]
    assert [monitor.name for monitor in down.items] == ["alpha"]
    assert (paused.limit, paused.offset) == (50, 0)


@pytest.mark.parametrize(("limit", "offset"), [(0, 0), (201, 0), (50, -1)])
async def test_list_rejects_out_of_range_paging(service: MonitorService, limit: int, offset: int):
    with pytest.raises(DomainValidationError):
        await service.list(limit=limit, offset=offset)


# --- update -------------------------------------------------------------------------------


async def test_update_with_no_fields_raises_domain_validation_error(service: MonitorService):
    created = await service.create(_create())

    with pytest.raises(DomainValidationError) as exc:
        await service.update(created.id, MonitorUpdate())

    assert exc.value.code == "validation_error"
    assert exc.value.exit_code == 5


async def test_update_of_only_the_interval_below_the_current_timeout_is_rejected(
    service: MonitorService,
):
    created = await service.create(_create(interval_seconds=60, timeout_seconds=15))

    with pytest.raises(DomainValidationError, match="timeout_seconds must be lower"):
        await service.update(created.id, MonitorUpdate(interval_seconds=10))

    assert (await service.get(created.id)).interval_seconds == 60


async def test_update_of_a_keyword_on_a_head_monitor_is_rejected(service: MonitorService):
    created = await service.create(_create(method=HttpMethod.HEAD))

    with pytest.raises(DomainValidationError, match="keyword requires method GET"):
        await service.update(created.id, MonitorUpdate(keyword="ok"))


async def test_update_to_head_while_a_keyword_is_set_is_rejected(service: MonitorService):
    created = await service.create(_create(keyword="ok"))

    with pytest.raises(DomainValidationError, match="keyword requires method GET"):
        await service.update(created.id, MonitorUpdate(method=HttpMethod.HEAD))


async def test_update_to_head_that_clears_the_keyword_is_accepted(service: MonitorService):
    created = await service.create(_create(keyword="ok"))

    updated = await service.update(created.id, MonitorUpdate(method=HttpMethod.HEAD, keyword=None))

    assert (updated.method, updated.keyword) == (HttpMethod.HEAD, None)


async def test_update_validates_interval_and_timeout_against_each_other(service: MonitorService):
    created = await service.create(_create(interval_seconds=60, timeout_seconds=15))

    updated = await service.update(
        created.id, MonitorUpdate(interval_seconds=10, timeout_seconds=5)
    )

    assert (updated.interval_seconds, updated.timeout_seconds) == (10, 5)


async def test_update_applies_changes_and_bumps_only_updated_at(
    service: MonitorService, frozen_clock: FrozenClock
):
    created = await service.create(_create())
    later = frozen_clock.advance(90)

    updated = await service.update(
        created.id,
        MonitorUpdate(url="https://payments.example.test/v2/health", failure_threshold=5),
    )

    assert updated.url == "https://payments.example.test/v2/health"
    assert updated.failure_threshold == 5
    assert updated.created_at == FROZEN_START
    assert updated.updated_at == later
    assert await service.get(created.id) == updated


async def test_update_renames_a_monitor(service: MonitorService):
    created = await service.create(_create())

    renamed = await service.update(created.id, MonitorUpdate(name="payments-v2"))

    assert renamed.name == "payments-v2"
    assert (await service.get_by_name("payments-v2")).id == created.id


async def test_update_keeping_the_same_name_is_not_a_conflict(service: MonitorService):
    created = await service.create(_create())

    updated = await service.update(created.id, MonitorUpdate(name="payments-api", enabled=False))

    assert updated.enabled is False


async def test_update_to_a_taken_name_raises_monitor_name_taken(service: MonitorService):
    await service.create(_create("alpha"))
    bravo = await service.create(_create("bravo"))

    with pytest.raises(ConflictError) as exc:
        await service.update(bravo.id, MonitorUpdate(name="alpha"))

    assert exc.value.code == "monitor_name_taken"


async def test_update_rename_falls_back_to_the_unique_constraint(
    service: MonitorService, monkeypatch: pytest.MonkeyPatch
):
    await service.create(_create("alpha"))
    bravo = await service.create(_create("bravo"))
    real_get_by_name = MonitorRepository.get_by_name

    async def _hide_alpha(self: MonitorRepository, name: str) -> Monitor | None:
        return None if name == "alpha" else await real_get_by_name(self, name)

    monkeypatch.setattr(MonitorRepository, "get_by_name", _hide_alpha)

    with pytest.raises(ConflictError) as exc:
        await service.update(bravo.id, MonitorUpdate(name="alpha"))

    assert exc.value.code == "monitor_name_taken"


async def test_update_an_unknown_monitor_raises_not_found(service: MonitorService):
    with pytest.raises(NotFoundError):
        await service.update(uuid.uuid4(), MonitorUpdate(interval_seconds=30))


async def test_update_never_writes_runtime_state(
    service: MonitorService, session_factory: SessionFactory
):
    created = await service.create(_create())
    await _set_runtime_state(session_factory, created.id)
    before = _runtime_state(await service.get(created.id))

    updated = await service.update(created.id, MonitorUpdate(interval_seconds=120))

    assert _runtime_state(updated) == before
    assert _runtime_state(await service.get(created.id)) == before


# --- pause / resume ---------------------------------------------------------------------


async def test_pause_and_resume_are_idempotent_and_keep_runtime_state(
    service: MonitorService, session_factory: SessionFactory, frozen_clock: FrozenClock
):
    created = await service.create(_create())
    await _set_runtime_state(session_factory, created.id)
    before = _runtime_state(await service.get(created.id))

    paused_at = frozen_clock.advance(10)
    paused = await service.pause(created.id)
    frozen_clock.advance(10)
    paused_again = await service.pause(created.id)

    assert paused.enabled is paused_again.enabled is False
    assert paused.updated_at == paused_again.updated_at == paused_at

    resumed_at = frozen_clock.advance(10)
    resumed = await service.resume(created.id)
    frozen_clock.advance(10)
    resumed_again = await service.resume(created.id)

    assert resumed.enabled is resumed_again.enabled is True
    assert resumed.updated_at == resumed_again.updated_at == resumed_at

    for state in (paused, paused_again, resumed, resumed_again):
        assert _runtime_state(state) == before
    assert _runtime_state(await service.get(created.id)) == before


async def test_resume_of_an_enabled_monitor_does_not_write(service: MonitorService):
    created = await service.create(_create())

    resumed = await service.resume(created.id)

    assert resumed == created


@pytest.mark.parametrize("action", ["pause", "resume"])
async def test_pause_and_resume_an_unknown_monitor_raise_not_found(
    service: MonitorService, action: str
):
    with pytest.raises(NotFoundError):
        await getattr(service, action)(uuid.uuid4())


# --- delete -------------------------------------------------------------------------------


async def test_delete_removes_the_monitor(service: MonitorService):
    created = await service.create(_create())

    await service.delete(created.id)

    with pytest.raises(NotFoundError):
        await service.get(created.id)
    assert (await service.list()).total == 0


async def test_delete_an_unknown_monitor_raises_not_found(service: MonitorService):
    with pytest.raises(NotFoundError):
        await service.delete(uuid.uuid4())


# --- database errors ----------------------------------------------------------------------


async def test_a_driver_operational_error_raises_database_unavailable(
    tmp_path: Path, frozen_clock: FrozenClock
):
    # A fresh SQLite file with no tables: the query fails with OperationalError ("no such
    # table") on a connection that opened fine. A *failed connect* is avoided on purpose:
    # aiosqlite 0.22 then queues a thread shutdown without awaiting it, which races the
    # event loop's close and can surface as an unhandled thread exception in a later test.
    unmigrated = tmp_path / "unmigrated.db"
    engine = create_engine(
        Settings(_env_file=None, database_url=f"sqlite:///{unmigrated.as_posix()}")
    )
    try:
        service = MonitorService(create_session_factory(engine), frozen_clock)

        with pytest.raises(DatabaseUnavailableError) as exc:
            await service.list()
    finally:
        await engine.dispose()

    assert exc.value.code == "database_unavailable"
    assert exc.value.exit_code == 8


async def test_enabled_schedules_returns_id_and_interval_of_enabled_monitors_only(
    service: MonitorService,
):
    hourly = await service.create(_create("hourly", interval_seconds=3600))
    fast = await service.create(_create("fast", interval_seconds=10, timeout_seconds=5.0))
    paused = await service.create(_create("paused"))
    await service.pause(paused.id)

    schedules = await service.enabled_schedules()

    assert schedules == tuple(
        sorted(
            [MonitorSchedule(hourly.id, 3600), MonitorSchedule(fast.id, 10)],
            key=lambda schedule: schedule.monitor_id,
        )
    )


# --- overdue (§8.7) ----------------------------------------------------------------------


async def test_every_read_reports_an_overdue_monitor_until_it_is_paused(
    service: MonitorService, frozen_clock: FrozenClock
):
    created = await service.create(_create(interval_seconds=60, timeout_seconds=10))
    assert created.overdue is False  # brand new: a full allowance before its first check is late

    frozen_clock.advance(160)
    assert (await service.get(created.id)).overdue is False
    frozen_clock.advance(1)
    assert (await service.get(created.id)).overdue is True
    assert (await service.get_by_name(created.name)).overdue is True
    assert [monitor.overdue for monitor in (await service.list()).items] == [True]

    assert (await service.pause(created.id)).overdue is False
    frozen_clock.advance(86_400)
    assert (await service.get(created.id)).overdue is False
    # Resuming starts a new allowance.
    assert (await service.resume(created.id)).overdue is False


async def test_editing_a_stuck_monitor_restarts_its_overdue_allowance(
    service: MonitorService, frozen_clock: FrozenClock
):
    """The accepted tradeoff of measuring from ``updated_at`` (ADR-16)."""
    created = await service.create(_create(interval_seconds=60, timeout_seconds=10))
    frozen_clock.advance(161)
    assert (await service.get(created.id)).overdue is True

    renamed = await service.update(created.id, MonitorUpdate(name="renamed-api"))

    assert renamed.overdue is False
    frozen_clock.advance(161)
    assert (await service.get(created.id)).overdue is True
