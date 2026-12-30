"""``WorkerHeartbeatRepository`` on a real database (ARCHITECTURE §8.7, ADR-16)."""

from datetime import timedelta

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from tests.conftest import FROZEN_START

from pulseops.db.models import WorkerHeartbeat
from pulseops.repositories.worker_heartbeats import WorkerHeartbeatRepository


async def test_the_first_heartbeat_inserts_the_row_and_later_ones_update_it(
    session: AsyncSession,
):
    repository = WorkerHeartbeatRepository(session)
    assert await repository.last_seen_at() is None

    await repository.record(FROZEN_START, alert_webhook_configured=None)
    assert await repository.last_seen_at() == FROZEN_START

    await repository.record(FROZEN_START + timedelta(seconds=15), alert_webhook_configured=True)
    assert await repository.last_seen_at() == FROZEN_START + timedelta(seconds=15)
    assert await session.scalar(select(func.count()).select_from(WorkerHeartbeat)) == 1


async def test_the_table_accepts_only_the_one_row(session: AsyncSession):
    session.add(WorkerHeartbeat(id=2, last_seen_at=FROZEN_START))

    with pytest.raises(IntegrityError):
        await session.flush()
