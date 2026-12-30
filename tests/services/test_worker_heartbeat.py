"""``WorkerHeartbeatService``: record and judge the worker's heartbeat (ARCHITECTURE §8.7)."""

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from tests.conftest import FROZEN_START, FrozenClock

from pulseops.db.models import WorkerHeartbeat
from pulseops.domain.enums import WorkerState
from pulseops.domain.freshness import WORKER_STALE_AFTER
from pulseops.services.worker_heartbeat import (
    HEARTBEAT_INTERVAL,
    WorkerHeartbeatService,
    WorkerLiveness,
)


@pytest.fixture
def service(
    session_factory: async_sessionmaker[AsyncSession], frozen_clock: FrozenClock
) -> WorkerHeartbeatService:
    return WorkerHeartbeatService(session_factory, frozen_clock)


def test_three_heartbeats_may_be_lost_before_the_worker_is_stale():
    assert HEARTBEAT_INTERVAL * 4 == WORKER_STALE_AFTER


async def test_liveness_goes_from_never_to_ok_to_stale_and_back(
    service: WorkerHeartbeatService, frozen_clock: FrozenClock
):
    assert await service.liveness() == WorkerLiveness(WorkerState.NEVER, None, FROZEN_START)

    await service.beat()
    assert await service.liveness() == WorkerLiveness(WorkerState.OK, FROZEN_START, FROZEN_START)

    later = frozen_clock.advance(61)
    assert await service.liveness() == WorkerLiveness(WorkerState.STALE, FROZEN_START, later)

    # A restarted worker beats at once, on the same row.
    await service.beat()
    assert await service.liveness() == WorkerLiveness(WorkerState.OK, later, later)


async def test_each_beat_replaces_what_the_worker_says_about_its_webhook(
    service: WorkerHeartbeatService, session_factory: async_sessionmaker[AsyncSession]
):
    seen: list[bool | None] = []

    for configured in (True, False, None):
        await service.beat(alert_webhook_configured=configured)
        async with session_factory() as session:
            [row] = (await session.execute(select(WorkerHeartbeat))).scalars()
        seen.append(row.alert_webhook_configured)

    assert seen == [True, False, None]
