"""``LogWatchOffsetService``: the worker's persisted watch positions (§12.5, ADR-15, #54)."""

import uuid
from pathlib import Path

import pytest
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from tests.conftest import FrozenClock

from pulseops.core.config import Settings
from pulseops.core.errors import DatabaseUnavailableError
from pulseops.db.engine import create_engine, create_session_factory
from pulseops.db.models import LogWatchOffset, Monitor
from pulseops.services.log_watch import FileIdentity, SavedOffset
from pulseops.services.log_watch_offsets import LogWatchOffsetService

type SessionFactory = async_sessionmaker[AsyncSession]

KEY = "/var/log/app.jsonl"


@pytest.fixture
def service(session_factory: SessionFactory, frozen_clock: FrozenClock) -> LogWatchOffsetService:
    return LogWatchOffsetService(session_factory, frozen_clock)


async def _rows(session_factory: SessionFactory) -> list[LogWatchOffset]:
    async with session_factory() as session:
        return list(await session.scalars(select(LogWatchOffset)))


async def _monitor(session_factory: SessionFactory) -> Monitor:
    async with session_factory() as session, session.begin():
        monitor = Monitor(name="edge", url="https://edge.example.test/health")
        session.add(monitor)
    return monitor


async def test_load_returns_none_for_a_file_never_saved(service: LogWatchOffsetService):
    assert await service.load(KEY) is None


async def test_save_inserts_then_updates_one_row_per_path(
    service: LogWatchOffsetService, session_factory: SessionFactory, frozen_clock: FrozenClock
):
    await service.save(KEY, SavedOffset(FileIdentity(2049, 131), 100), None)
    frozen_clock.advance(5)
    await service.save(KEY, SavedOffset(FileIdentity(2049, 132), 250), None)

    (row,) = await _rows(session_factory)
    assert (row.path_key, row.file_device, row.file_inode, row.byte_offset) == (
        KEY,
        "2049",
        "132",
        250,
    )
    assert row.updated_at == frozen_clock.now()
    assert await service.load(KEY) == SavedOffset(FileIdentity(2049, 132), 250)


async def test_identities_round_trip_beyond_a_signed_64_bit_integer(
    service: LogWatchOffsetService,
):
    # Windows ReFS file ids are 128-bit; st_dev is unsigned on POSIX.
    identity = FileIdentity(2**64 - 1, 2**127 + 3)

    await service.save(KEY, SavedOffset(identity, 2**40), None)

    assert await service.load(KEY) == SavedOffset(identity, 2**40)


async def test_an_unknown_identity_is_stored_as_null(
    service: LogWatchOffsetService, session_factory: SessionFactory
):
    await service.save(KEY, SavedOffset(None, 9), None)

    (row,) = await _rows(session_factory)
    assert (row.file_device, row.file_inode) == (None, None)
    assert await service.load(KEY) == SavedOffset(None, 9)


async def test_paths_are_saved_independently(service: LogWatchOffsetService):
    await service.save(KEY, SavedOffset(None, 1), None)
    await service.save("/var/log/access.log", SavedOffset(None, 2), None)

    assert await service.load(KEY) == SavedOffset(None, 1)
    assert await service.load("/var/log/access.log") == SavedOffset(None, 2)


async def test_save_links_the_monitor_and_unlinks_a_deleted_one(
    service: LogWatchOffsetService, session_factory: SessionFactory
):
    monitor = await _monitor(session_factory)
    await service.save(KEY, SavedOffset(None, 1), monitor.id)
    assert [row.monitor_id for row in await _rows(session_factory)] == [monitor.id]

    async with session_factory() as session, session.begin():
        await session.execute(delete(Monitor))
    # The watch still holds the old id: the save stores NULL instead of failing the FK.
    await service.save(KEY, SavedOffset(None, 2), monitor.id)
    await service.save("/var/log/new.log", SavedOffset(None, 3), uuid.uuid4())

    assert {(row.path_key, row.monitor_id) for row in await _rows(session_factory)} == {
        (KEY, None),
        ("/var/log/new.log", None),
    }


async def test_a_database_outage_raises_database_unavailable(
    tmp_path: Path, frozen_clock: FrozenClock
):
    # No tables: the query fails with OperationalError on a connection that opened fine.
    unmigrated = tmp_path / "unmigrated.db"
    engine = create_engine(
        Settings(_env_file=None, database_url=f"sqlite:///{unmigrated.as_posix()}")
    )
    try:
        service = LogWatchOffsetService(create_session_factory(engine), frozen_clock)
        with pytest.raises(DatabaseUnavailableError):
            await service.load(KEY)
        with pytest.raises(DatabaseUnavailableError):
            await service.save(KEY, SavedOffset(None, 0), None)
    finally:
        await engine.dispose()
