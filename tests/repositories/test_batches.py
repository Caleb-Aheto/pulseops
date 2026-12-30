"""Batched deletes: each batch is bounded and reads an index, never the whole table (ADR-17)."""

from collections.abc import Awaitable, Callable, Iterator
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import event
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession
from tests.conftest import FROZEN_START

from pulseops.db.models import AlertDelivery, AuditReport, Monitor, ProbeRun
from pulseops.domain.enums import (
    AlertDeliveryStatus,
    AlertEvent,
    LogFormat,
    ProbeOutcome,
    ProbeTrigger,
    Severity,
)
from pulseops.repositories.alert_deliveries import AlertDeliveryRepository
from pulseops.repositories.audit_reports import AuditReportRepository
from pulseops.repositories.probe_runs import ProbeRunRepository

type Prune = Callable[[AsyncSession, Monitor], Awaitable[int]]

LIMIT = 3


@pytest.fixture
def executed(engine: AsyncEngine) -> Iterator[list[tuple[str, Any]]]:
    """Every statement the engine runs, with its parameters."""
    seen: list[tuple[str, Any]] = []

    def record(*args: Any) -> None:  # noqa: ANN401 - SQLAlchemy event signature
        seen.append((args[2], args[3]))

    event.listen(engine.sync_engine, "before_cursor_execute", record)
    yield seen
    event.remove(engine.sync_engine, "before_cursor_execute", record)


async def _seed(session: AsyncSession, rows: int = 5) -> Monitor:
    monitor = Monitor(name="payments-api", url="https://payments.example.test/health")
    session.add(monitor)
    await session.flush()
    for index in range(rows):
        at = FROZEN_START - timedelta(days=1 + index)
        session.add_all(
            [
                ProbeRun(
                    monitor_id=monitor.id,
                    trigger=ProbeTrigger.SCHEDULED,
                    started_at=at,
                    finished_at=at,
                    duration_ms=1,
                    outcome=ProbeOutcome.SUCCESS,
                ),
                AlertDelivery(
                    event_type=AlertEvent.TEST,
                    severity=Severity.INFO,
                    title="PulseOps test alert",
                    status=AlertDeliveryStatus.DELIVERED,
                    attempts=1,
                    created_at=at,
                    completed_at=at,
                ),
                AuditReport(
                    source_name="app.jsonl",
                    source_sha256="",
                    source_bytes=0,
                    log_format=LogFormat.JSONL,
                    created_at=at,
                ),
            ]
        )
    await session.flush()
    return monitor


def _prune_runs(session: AsyncSession, monitor: Monitor) -> Awaitable[int]:
    return ProbeRunRepository(session).delete_started_before(monitor.id, FROZEN_START, limit=LIMIT)


def _prune_deliveries(session: AsyncSession, monitor: Monitor) -> Awaitable[int]:
    return AlertDeliveryRepository(session).delete_created_before(FROZEN_START, limit=LIMIT)


def _prune_reports(session: AsyncSession, monitor: Monitor) -> Awaitable[int]:
    return AuditReportRepository(session).delete_created_before(FROZEN_START, limit=LIMIT)


@pytest.mark.parametrize("prune", [_prune_runs, _prune_deliveries, _prune_reports])
async def test_a_batch_deletes_at_most_its_limit(session: AsyncSession, prune: Prune):
    monitor = await _seed(session)

    assert [await prune(session, monitor) for _ in range(3)] == [3, 2, 0]


@pytest.mark.parametrize(
    ("prune", "table", "index"),
    [
        (_prune_runs, "probe_runs", "ix_probe_runs_monitor_id_started_at"),
        (_prune_deliveries, "alert_deliveries", "ix_alert_deliveries_created_at"),
        (_prune_reports, "audit_reports", "ix_audit_reports_created_at"),
    ],
)
async def test_a_batch_finds_its_rows_through_an_index(
    session: AsyncSession,
    executed: list[tuple[str, Any]],
    prune: Prune,
    table: str,
    index: str,
):
    if session.get_bind().dialect.name != "sqlite":
        pytest.skip("PostgreSQL plans by row count: on a tiny table it always prefers a scan")
    monitor = await _seed(session)
    executed.clear()
    await prune(session, monitor)
    [(statement, parameters)] = executed

    connection = await session.connection()
    plan = await connection.exec_driver_sql(f"EXPLAIN QUERY PLAN {statement}", parameters)
    steps = [str(row[-1]) for row in plan]

    assert any(step.startswith(f"SEARCH {table} USING") and index in step for step in steps), steps
    assert not [step for step in steps if step.startswith(f"SCAN {table}")], steps
    assert not [step for step in steps if "TEMP B-TREE FOR ORDER BY" in step], steps
