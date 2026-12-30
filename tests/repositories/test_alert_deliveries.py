"""``AlertDeliveryRepository`` on a real database (ARCHITECTURE §8.6, issue #50)."""

import uuid
from datetime import datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession
from tests.conftest import FROZEN_START

from pulseops.db.models import AlertDelivery, Monitor
from pulseops.domain.enums import AlertDeliveryStatus, AlertEvent, Severity
from pulseops.repositories.alert_deliveries import AlertDeliveryRepository


def _delivery(created_at: datetime, status: AlertDeliveryStatus) -> AlertDelivery:
    return AlertDelivery(
        event_type=AlertEvent.TEST,
        severity=Severity.INFO,
        title="PulseOps test alert",
        status=status,
        attempts=1,
        created_at=created_at,
        completed_at=created_at,
    )


async def test_list_orders_newest_first_and_filters_by_status(session: AsyncSession):
    repository = AlertDeliveryRepository(session)
    rows = [
        _delivery(FROZEN_START - timedelta(minutes=minutes), status)
        for minutes, status in [
            (3, AlertDeliveryStatus.DELIVERED),
            (1, AlertDeliveryStatus.FAILED),
            (2, AlertDeliveryStatus.DELIVERED),
        ]
    ]
    for row in rows:
        await repository.add(row)

    everything, total = await repository.list(limit=10, offset=0)
    delivered, delivered_total = await repository.list(
        status=AlertDeliveryStatus.DELIVERED, limit=1, offset=0
    )

    assert [row.created_at for row in everything] == sorted(
        (row.created_at for row in rows), reverse=True
    )
    assert total == 3
    assert delivered_total == 2
    assert [row.id for row in delivered] == [rows[2].id]


async def test_delete_created_before_keeps_the_cutoff(session: AsyncSession):
    repository = AlertDeliveryRepository(session)
    for created_at in (FROZEN_START - timedelta(seconds=1), FROZEN_START, FROZEN_START):
        await repository.add(_delivery(created_at, AlertDeliveryStatus.DELIVERED))

    assert await repository.delete_created_before(FROZEN_START, limit=10) == 1
    assert (await repository.list(limit=10, offset=0))[1] == 2


async def test_monitor_exists(session: AsyncSession):
    monitor = Monitor(name="payments-api", url="https://payments.example.test/health")
    session.add(monitor)
    await session.flush()
    repository = AlertDeliveryRepository(session)

    assert await repository.monitor_exists(monitor.id) is True
    assert await repository.monitor_exists(uuid.uuid4()) is False
