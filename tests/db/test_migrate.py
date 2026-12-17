"""Tests for the programmatic Alembic API and the packaged revisions (ARCHITECTURE §6.5, §16)."""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from alembic import command
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

from pulseops.core.config import Settings
from pulseops.core.errors import DatabaseUnavailableError
from pulseops.db import migrate
from pulseops.db.engine import create_engine

CORE_TABLES = frozenset(
    {"monitors", "probe_runs", "incidents", "audit_reports", "alert_deliveries"}
)
BASELINE = "88c679eb5481"
TLS_EXPIRY = "ec4f3bb1b9e7"  # #48: monitors.tls_expires_at and monitors.tls_alert_level
ALERT_DELIVERIES = "575d9f726d17"  # #50: the alert_deliveries table


async def _table_names(engine: AsyncEngine) -> set[str]:
    async with engine.connect() as connection:
        names = await connection.run_sync(lambda sync: inspect(sync).get_table_names())
    return set(names)


def test_packaged_scripts_are_one_linear_chain_from_the_core_tables_baseline():
    scripts = ScriptDirectory.from_config(migrate.build_config())

    # Newest first.
    revisions = list(scripts.walk_revisions())

    assert [revision.revision for revision in revisions] == [ALERT_DELIVERIES, TLS_EXPIRY, BASELINE]
    assert revisions[-1].down_revision is None
    assert revisions[-1].doc == "create core tables"
    assert revisions[1].down_revision == BASELINE
    assert revisions[1].doc.startswith("add monitor tls expiry columns")
    assert revisions[0].down_revision == TLS_EXPIRY
    assert revisions[0].doc.startswith("create alert deliveries table")
    assert migrate.head_revision() == ALERT_DELIVERIES


async def _monitor_columns(engine: AsyncEngine) -> dict[str, dict[str, object]]:
    async with engine.connect() as connection:
        columns = await connection.run_sync(lambda sync: inspect(sync).get_columns("monitors"))
    return {column["name"]: column for column in columns}


async def _insert_baseline_monitor(engine: AsyncEngine) -> None:
    """A monitor row as the baseline schema stores it, before the TLS columns exist."""
    async with engine.begin() as connection:
        await connection.execute(
            text(
                "INSERT INTO monitors (id, name, url, method, expected_status_codes,"
                " interval_seconds, timeout_seconds, follow_redirects, verify_tls,"
                " failure_threshold, recovery_threshold, reopen_cooldown_seconds, enabled,"
                " status, consecutive_failures, consecutive_successes, created_at, updated_at)"
                " VALUES ('0123456789abcdef0123456789abcdef', 'legacy', 'https://x.test',"
                " 'GET', '[200]', 60, 10.0, true, true, 3, 2, 300, true, 'unknown', 0, 0,"
                " CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
            )
        )


async def test_tls_expiry_revision_adds_both_columns_and_backfills_none(
    empty_engine: AsyncEngine,
):
    await migrate.upgrade(empty_engine, BASELINE)
    assert {"tls_expires_at", "tls_alert_level"}.isdisjoint(await _monitor_columns(empty_engine))
    await _insert_baseline_monitor(empty_engine)

    await migrate.upgrade(empty_engine, TLS_EXPIRY)

    columns = await _monitor_columns(empty_engine)
    assert columns["tls_expires_at"]["nullable"] is True
    assert columns["tls_alert_level"]["nullable"] is False
    async with empty_engine.connect() as connection:
        row = (
            await connection.execute(text("SELECT tls_expires_at, tls_alert_level FROM monitors"))
        ).one()
    # An existing monitor starts with no known certificate and no alert level.
    assert tuple(row) == (None, "none")


async def test_tls_alert_level_rejects_values_outside_the_enum(empty_engine: AsyncEngine):
    await migrate.upgrade(empty_engine)
    await _insert_baseline_monitor(empty_engine)

    with pytest.raises(IntegrityError, match="ck_monitors_tls_alert_level"):
        async with empty_engine.begin() as connection:
            await connection.execute(text("UPDATE monitors SET tls_alert_level = 'soon'"))


async def test_tls_expiry_revision_downgrades_to_the_baseline_and_back(
    empty_engine: AsyncEngine,
):
    await migrate.upgrade(empty_engine)
    await _insert_baseline_monitor(empty_engine)

    await migrate.run_command(empty_engine, lambda config: command.downgrade(config, BASELINE))

    assert await migrate.current_revision(empty_engine) == BASELINE
    assert {"tls_expires_at", "tls_alert_level"}.isdisjoint(await _monitor_columns(empty_engine))
    await migrate.upgrade(empty_engine)
    assert await migrate.current_revision(empty_engine) == ALERT_DELIVERIES
    await migrate.run_command(empty_engine, command.check)


async def test_upgrade_downgrade_upgrade_round_trip_leaves_no_drift(empty_engine: AsyncEngine):
    head = migrate.head_revision()

    await migrate.upgrade(empty_engine)
    assert await _table_names(empty_engine) == CORE_TABLES | {"alembic_version"}
    assert await migrate.current_revision(empty_engine) == head

    await migrate.run_command(empty_engine, lambda config: command.downgrade(config, "base"))
    assert await _table_names(empty_engine) == {"alembic_version"}
    assert await migrate.current_revision(empty_engine) is None

    await migrate.upgrade(empty_engine, "head")
    assert await _table_names(empty_engine) == CORE_TABLES | {"alembic_version"}
    assert await migrate.current_revision(empty_engine) == head

    # `alembic check`: raises AutogenerateDiffsDetected if the models and migrations drift.
    await migrate.run_command(empty_engine, command.check)


async def test_is_at_head_is_false_until_upgraded(empty_engine: AsyncEngine):
    assert await migrate.current_revision(empty_engine) is None
    assert await migrate.is_at_head(empty_engine) is False

    await migrate.upgrade(empty_engine)

    assert await migrate.is_at_head(empty_engine) is True


@pytest.fixture
async def unreachable_engine(tmp_path: Path) -> AsyncIterator[AsyncEngine]:
    # SQLite cannot create a file inside a directory that does not exist.
    url = f"sqlite+aiosqlite:///{(tmp_path / 'missing' / 'pulseops.db').as_posix()}"
    engine = create_engine(Settings(_env_file=None, database_url=url))
    yield engine
    await engine.dispose()


async def test_upgrade_reports_an_unreachable_database_as_unavailable(
    unreachable_engine: AsyncEngine,
):
    with pytest.raises(DatabaseUnavailableError, match="unable to open database file") as excinfo:
        await migrate.upgrade(unreachable_engine)

    assert excinfo.value.code == "database_unavailable"
    assert excinfo.value.exit_code == 8


async def test_current_revision_reports_an_unreachable_database_as_unavailable(
    unreachable_engine: AsyncEngine,
):
    with pytest.raises(DatabaseUnavailableError):
        await migrate.current_revision(unreachable_engine)


# --- #50: alert_deliveries ---------------------------------------------------------------------

_DELIVERY_INSERT = (
    "INSERT INTO alert_deliveries (id, event_type, severity, title, monitor_id, monitor_name,"
    " status, attempts, http_status, error_summary, created_at, completed_at)"
    " VALUES ('fedcba9876543210fedcba9876543210', :event_type, 'critical', 'legacy is down',"
    " '0123456789abcdef0123456789abcdef', 'legacy', :status, :attempts, 503,"
    " 'HTTP 503 Service Unavailable', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
)


async def _insert_delivery(
    engine: AsyncEngine,
    *,
    event_type: str = "incident.opened",
    status: str = "failed",
    attempts: int = 3,
) -> None:
    async with engine.begin() as connection:
        await connection.execute(
            text(_DELIVERY_INSERT),
            {"event_type": event_type, "status": status, "attempts": attempts},
        )


async def test_alert_deliveries_revision_creates_the_table_and_downgrades_cleanly(
    empty_engine: AsyncEngine,
):
    await migrate.upgrade(empty_engine, TLS_EXPIRY)
    assert "alert_deliveries" not in await _table_names(empty_engine)

    await migrate.upgrade(empty_engine, ALERT_DELIVERIES)
    assert "alert_deliveries" in await _table_names(empty_engine)
    await _insert_baseline_monitor(empty_engine)
    await _insert_delivery(empty_engine)

    await migrate.run_command(empty_engine, lambda config: command.downgrade(config, TLS_EXPIRY))
    assert "alert_deliveries" not in await _table_names(empty_engine)
    assert await migrate.current_revision(empty_engine) == TLS_EXPIRY
    await migrate.upgrade(empty_engine)
    assert await migrate.current_revision(empty_engine) == ALERT_DELIVERIES
    await migrate.run_command(empty_engine, command.check)


async def test_deleting_a_monitor_keeps_its_deliveries_with_a_null_id_and_the_name(
    empty_engine: AsyncEngine,
):
    await migrate.upgrade(empty_engine)
    await _insert_baseline_monitor(empty_engine)
    await _insert_delivery(empty_engine)

    async with empty_engine.begin() as connection:
        await connection.execute(text("DELETE FROM monitors"))
    async with empty_engine.connect() as connection:
        row = (
            await connection.execute(text("SELECT monitor_id, monitor_name FROM alert_deliveries"))
        ).one()

    assert tuple(row) == (None, "legacy")


@pytest.mark.parametrize(
    ("values", "constraint"),
    [
        ({"event_type": "incident.paged"}, "ck_alert_deliveries_alert_event"),
        ({"status": "pending"}, "ck_alert_deliveries_alert_delivery_status"),
        ({"attempts": 0}, "ck_alert_deliveries_attempts_positive"),
    ],
)
async def test_alert_deliveries_check_constraints_reject_invalid_rows(
    empty_engine: AsyncEngine, values: dict[str, object], constraint: str
):
    await migrate.upgrade(empty_engine)
    await _insert_baseline_monitor(empty_engine)

    with pytest.raises(IntegrityError, match=constraint):
        await _insert_delivery(empty_engine, **values)  # type: ignore[arg-type]  # mixed test values
