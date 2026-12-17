"""``LogWatchOffsetRepository`` on a real database (ARCHITECTURE §12.5, issue #54)."""

import uuid

import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from tests.conftest import FROZEN_START

from pulseops.db.models import LogWatchOffset, Monitor
from pulseops.repositories.log_watch_offsets import LogWatchOffsetRepository


def _offset(path_key: str = "/var/log/app.jsonl", byte_offset: int = 42) -> LogWatchOffset:
    return LogWatchOffset(
        path_key=path_key,
        file_device="2049",
        file_inode="131",
        byte_offset=byte_offset,
        updated_at=FROZEN_START,
    )


async def test_get_returns_the_row_of_a_path_key_or_none(session: AsyncSession):
    repository = LogWatchOffsetRepository(session)
    saved = await repository.add(_offset())

    assert await repository.get("/var/log/app.jsonl") is saved
    assert await repository.get("/var/log/other.jsonl") is None


async def test_a_path_key_has_at_most_one_row(session: AsyncSession):
    repository = LogWatchOffsetRepository(session)
    await repository.add(_offset())

    with pytest.raises(IntegrityError):
        await repository.add(_offset(byte_offset=7))


async def test_monitor_exists_tells_a_deleted_monitor_apart(session: AsyncSession):
    repository = LogWatchOffsetRepository(session)
    monitor = Monitor(name="edge", url="https://edge.example.test/health")
    session.add(monitor)
    await session.flush()

    assert await repository.monitor_exists(monitor.id) is True
    assert await repository.monitor_exists(uuid.uuid4()) is False
