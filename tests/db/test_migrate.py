"""Tests for the programmatic Alembic API and the packaged revisions (ARCHITECTURE §6.5, §16)."""

import uuid
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from alembic import command
from alembic.script import ScriptDirectory
from sqlalchemy import JSON, Uuid, bindparam, inspect, text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

from pulseops.core.config import Settings
from pulseops.core.errors import DatabaseUnavailableError
from pulseops.db import migrate
from pulseops.db.engine import create_engine

CORE_TABLES = frozenset(
    {
        "monitors",
        "probe_runs",
        "incidents",
        "audit_reports",
        "alert_deliveries",
        "alert_outbox",
        "log_watch_offsets",
        "worker_heartbeats",
    }
)
BASELINE = "88c679eb5481"
TLS_EXPIRY = "ec4f3bb1b9e7"  # #48: monitors.tls_expires_at and monitors.tls_alert_level
ALERT_DELIVERIES = "575d9f726d17"  # #50: the alert_deliveries table
LOG_WATCH_OFFSETS = "e53e3a965238"  # #54: the log_watch_offsets table
WORKER_HEARTBEATS = "62d7c614ebdd"  # ADR-16: the worker_heartbeats table
RETENTION_INDEXES = "d8420885423b"  # ADR-17: four indexes, no table or column
ALERT_OUTBOX = "19b00d2d55d5"  # ADR-18: alert_outbox and worker_heartbeats.alert_webhook_configured


async def _table_names(engine: AsyncEngine) -> set[str]:
    async with engine.connect() as connection:
        names = await connection.run_sync(lambda sync: inspect(sync).get_table_names())
    return set(names)


def test_packaged_scripts_are_one_linear_chain_from_the_core_tables_baseline():
    scripts = ScriptDirectory.from_config(migrate.build_config())

    # Newest first.
    revisions = list(scripts.walk_revisions())

    assert [revision.revision for revision in revisions] == [
        ALERT_OUTBOX,
        RETENTION_INDEXES,
        WORKER_HEARTBEATS,
        LOG_WATCH_OFFSETS,
        ALERT_DELIVERIES,
        TLS_EXPIRY,
        BASELINE,
    ]
    assert revisions[-1].down_revision is None
    assert revisions[-1].doc == "create core tables"
    assert revisions[5].down_revision == BASELINE
    assert revisions[5].doc.startswith("add monitor tls expiry columns")
    assert revisions[4].down_revision == TLS_EXPIRY
    assert revisions[4].doc.startswith("create alert deliveries table")
    assert revisions[3].down_revision == ALERT_DELIVERIES
    assert revisions[3].doc.startswith("create log watch offsets table")
    assert revisions[2].down_revision == LOG_WATCH_OFFSETS
    assert revisions[2].doc.startswith("create worker heartbeats table")
    assert revisions[1].down_revision == WORKER_HEARTBEATS
    assert revisions[1].doc.startswith("add retention and overview indexes")
    assert migrate.head_revision() == ALERT_OUTBOX
    assert revisions[0].down_revision == RETENTION_INDEXES
    assert revisions[0].doc.startswith("create alert outbox table")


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
    assert await migrate.current_revision(empty_engine) == ALERT_OUTBOX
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
    assert await migrate.current_revision(empty_engine) == ALERT_OUTBOX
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


# --- #54: log_watch_offsets --------------------------------------------------------------------

# `id` is bound as a Uuid so each dialect gets its own form (CHAR(32) on SQLite, UUID on Postgres).
_OFFSET_INSERT = text(
    "INSERT INTO log_watch_offsets (id, path_key, file_device, file_inode, byte_offset,"
    " monitor_id, updated_at)"
    " VALUES (:id, :path_key, :file_device, :file_inode, :byte_offset,"
    " '0123456789abcdef0123456789abcdef', CURRENT_TIMESTAMP)"
).bindparams(bindparam("id", type_=Uuid()))


async def _insert_offset(
    engine: AsyncEngine,
    *,
    row_id: str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    path_key: str = "/var/log/app.jsonl",
    file_device: str | None = "2049",
    file_inode: str | None = "18446744073709551615",  # 2**64 - 1: beyond a signed BIGINT
    byte_offset: int = 4096,
) -> None:
    async with engine.begin() as connection:
        await connection.execute(
            _OFFSET_INSERT,
            {
                "id": uuid.UUID(row_id),
                "path_key": path_key,
                "file_device": file_device,
                "file_inode": file_inode,
                "byte_offset": byte_offset,
            },
        )


async def _offset_columns(engine: AsyncEngine) -> dict[str, dict[str, object]]:
    async with engine.connect() as connection:
        columns = await connection.run_sync(
            lambda sync: inspect(sync).get_columns("log_watch_offsets")
        )
    return {column["name"]: column for column in columns}


async def test_log_watch_offsets_revision_creates_the_table_and_downgrades_cleanly(
    empty_engine: AsyncEngine,
):
    await migrate.upgrade(empty_engine, ALERT_DELIVERIES)
    assert "log_watch_offsets" not in await _table_names(empty_engine)

    await migrate.upgrade(empty_engine, LOG_WATCH_OFFSETS)
    columns = await _offset_columns(empty_engine)
    assert set(columns) == {
        "id",
        "path_key",
        "file_device",
        "file_inode",
        "byte_offset",
        "monitor_id",
        "updated_at",
    }
    nullable = {name for name, column in columns.items() if column["nullable"]}
    assert nullable == {"file_device", "file_inode", "monitor_id"}
    await _insert_baseline_monitor(empty_engine)
    await _insert_offset(empty_engine)

    await migrate.run_command(
        empty_engine, lambda config: command.downgrade(config, ALERT_DELIVERIES)
    )
    assert "log_watch_offsets" not in await _table_names(empty_engine)
    assert await migrate.current_revision(empty_engine) == ALERT_DELIVERIES
    await migrate.upgrade(empty_engine)
    assert await migrate.current_revision(empty_engine) == ALERT_OUTBOX
    await migrate.run_command(empty_engine, command.check)


async def test_log_watch_offsets_store_identities_wider_than_a_signed_bigint(
    empty_engine: AsyncEngine,
):
    await migrate.upgrade(empty_engine)
    await _insert_baseline_monitor(empty_engine)
    await _insert_offset(empty_engine, byte_offset=2**40)  # a 1 TiB log needs a BIGINT

    async with empty_engine.connect() as connection:
        row = (
            await connection.execute(
                text("SELECT file_device, file_inode, byte_offset FROM log_watch_offsets")
            )
        ).one()

    assert tuple(row) == ("2049", "18446744073709551615", 2**40)


async def test_deleting_a_monitor_keeps_its_watch_offset_with_a_null_id(
    empty_engine: AsyncEngine,
):
    await migrate.upgrade(empty_engine)
    await _insert_baseline_monitor(empty_engine)
    await _insert_offset(empty_engine)

    async with empty_engine.begin() as connection:
        await connection.execute(text("DELETE FROM monitors"))
    async with empty_engine.connect() as connection:
        row = (
            await connection.execute(text("SELECT monitor_id, byte_offset FROM log_watch_offsets"))
        ).one()

    assert tuple(row) == (None, 4096)


@pytest.mark.parametrize(
    ("values", "constraint"),
    [
        ({"byte_offset": -1}, "ck_log_watch_offsets_byte_offset_nonneg"),
        ({"file_device": None}, "ck_log_watch_offsets_file_identity_complete"),
        ({"file_inode": None}, "ck_log_watch_offsets_file_identity_complete"),
    ],
)
async def test_log_watch_offsets_check_constraints_reject_invalid_rows(
    empty_engine: AsyncEngine, values: dict[str, object], constraint: str
):
    await migrate.upgrade(empty_engine)
    await _insert_baseline_monitor(empty_engine)

    with pytest.raises(IntegrityError, match=constraint):
        await _insert_offset(empty_engine, **values)  # type: ignore[arg-type]  # mixed test values


async def test_log_watch_offsets_allow_one_row_per_path_key(empty_engine: AsyncEngine):
    await migrate.upgrade(empty_engine)
    await _insert_baseline_monitor(empty_engine)
    await _insert_offset(empty_engine)
    # An unknown identity (inode 0 filesystems) stores both columns as NULL.
    await _insert_offset(
        empty_engine,
        row_id="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        path_key="c:\\logs\\app.log",
        file_device=None,
        file_inode=None,
    )

    with pytest.raises(IntegrityError, match="log_watch_offsets"):
        await _insert_offset(empty_engine, row_id="cccccccccccccccccccccccccccccccc")


async def test_worker_heartbeats_revision_starts_empty_and_downgrades_cleanly(
    empty_engine: AsyncEngine,
):
    await migrate.upgrade(empty_engine, LOG_WATCH_OFFSETS)
    assert "worker_heartbeats" not in await _table_names(empty_engine)
    await _insert_baseline_monitor(empty_engine)

    await migrate.upgrade(empty_engine, WORKER_HEARTBEATS)
    async with empty_engine.begin() as connection:
        # No row: "never reported" is not the same as "stale".
        assert await connection.scalar(text("SELECT count(*) FROM worker_heartbeats")) == 0
        await connection.execute(
            text(
                "INSERT INTO worker_heartbeats (id, last_seen_at) VALUES (1, '2026-01-01 12:00:00')"
            )
        )
    with pytest.raises(IntegrityError):
        async with empty_engine.begin() as connection:
            await connection.execute(
                text(
                    "INSERT INTO worker_heartbeats (id, last_seen_at)"
                    " VALUES (2, '2026-01-01 12:00:00')"
                )
            )

    await migrate.run_command(
        empty_engine, lambda config: command.downgrade(config, LOG_WATCH_OFFSETS)
    )
    assert "worker_heartbeats" not in await _table_names(empty_engine)
    async with empty_engine.connect() as connection:
        assert await connection.scalar(text("SELECT count(*) FROM monitors")) == 1
    await migrate.upgrade(empty_engine)
    assert await migrate.current_revision(empty_engine) == ALERT_OUTBOX
    await migrate.run_command(empty_engine, command.check)


async def _indexes(engine: AsyncEngine) -> set[tuple[str, str, tuple[str, ...]]]:
    """Every index of every table as ``(table, name, columns)``."""

    def read(sync: Connection) -> set[tuple[str, str, tuple[str, ...]]]:
        inspector = inspect(sync)
        return {
            (table, str(index["name"]), tuple(str(name) for name in index["column_names"]))
            for table in inspector.get_table_names()
            for index in inspector.get_indexes(table)
        }

    async with engine.connect() as connection:
        return await connection.run_sync(read)


async def test_the_retention_indexes_revision_adds_and_drops_exactly_four_indexes(
    empty_engine: AsyncEngine,
):
    await migrate.upgrade(empty_engine, WORKER_HEARTBEATS)
    await _insert_baseline_monitor(empty_engine)
    before = await _indexes(empty_engine)

    await migrate.upgrade(empty_engine, RETENTION_INDEXES)

    after = await _indexes(empty_engine)
    assert before < after
    assert after - before == {
        ("audit_reports", "ix_audit_reports_status_created_at", ("status", "created_at")),
        ("incidents", "ix_incidents_opening_probe_run_id", ("opening_probe_run_id",)),
        ("incidents", "ix_incidents_resolving_probe_run_id", ("resolving_probe_run_id",)),
        (
            "probe_runs",
            "ix_probe_runs_monitor_id_trigger_started_at_outcome_duration_ms",
            ("monitor_id", "trigger", "started_at", "outcome", "duration_ms"),
        ),
    }
    # PostgreSQL cuts longer names short, which would make `alembic check` see drift.
    assert max(len(name) for _, name, _ in after) <= 63

    await migrate.run_command(
        empty_engine, lambda config: command.downgrade(config, WORKER_HEARTBEATS)
    )
    assert await _indexes(empty_engine) == before
    assert await _table_names(empty_engine) == CORE_TABLES - {"alert_outbox"} | {"alembic_version"}
    async with empty_engine.connect() as connection:
        assert await connection.scalar(text("SELECT count(*) FROM monitors")) == 1
    await migrate.upgrade(empty_engine)
    await migrate.run_command(empty_engine, command.check)


# --- ADR-18: alert_outbox ------------------------------------------------------------------------

# Typed parameters, so each dialect gets its own form of UUID, JSON and timestamp.
_OUTBOX_INSERT = text(
    "INSERT INTO alert_outbox (id, event_type, severity, title, payload, attempts,"
    " next_attempt_at, created_at)"
    " VALUES (:id, 'incident.opened', 'critical', 'legacy is down', :payload, :attempts,"
    " CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)"
).bindparams(bindparam("id", type_=Uuid()), bindparam("payload", type_=JSON()))


async def _insert_outbox(engine: AsyncEngine, *, attempts: int = 0) -> None:
    async with engine.begin() as connection:
        await connection.execute(
            _OUTBOX_INSERT, {"id": uuid.uuid4(), "payload": {}, "attempts": attempts}
        )


async def _column_names(engine: AsyncEngine, table: str) -> set[str]:
    async with engine.connect() as connection:
        columns = await connection.run_sync(lambda sync: inspect(sync).get_columns(table))
    return {column["name"] for column in columns}


async def test_the_outbox_revision_keeps_the_history_and_the_heartbeat_both_ways(
    empty_engine: AsyncEngine,
):
    await migrate.upgrade(empty_engine, RETENTION_INDEXES)
    await _insert_baseline_monitor(empty_engine)
    await _insert_delivery(empty_engine)
    insert_heartbeat = (
        "INSERT INTO worker_heartbeats (id, last_seen_at) VALUES ({}, '2026-01-01 12:00:00')"
    )
    async with empty_engine.begin() as connection:
        await connection.execute(text(insert_heartbeat.format(1)))

    await migrate.upgrade(empty_engine, ALERT_OUTBOX)
    async with empty_engine.connect() as connection:
        # The old worker never said whether it has a webhook: unknown, not "no".
        flag = await connection.execute(
            text("SELECT alert_webhook_configured FROM worker_heartbeats")
        )
        assert flag.scalars().all() == [None]
        history = (await connection.execute(text("SELECT * FROM alert_deliveries"))).all()
    assert len(history) == 1
    await _insert_outbox(empty_engine)

    await migrate.run_command(
        empty_engine, lambda config: command.downgrade(config, RETENTION_INDEXES)
    )
    assert "alert_outbox" not in await _table_names(empty_engine)
    assert await _column_names(empty_engine, "worker_heartbeats") == {"id", "last_seen_at"}
    async with empty_engine.connect() as connection:
        after = (await connection.execute(text("SELECT * FROM alert_deliveries"))).all()
        assert await connection.scalar(text("SELECT count(*) FROM worker_heartbeats")) == 1
    assert after == history
    # SQLite rebuilds the table to drop the column: the single-row CHECK must survive that.
    with pytest.raises(IntegrityError, match="single_row"):
        async with empty_engine.begin() as connection:
            await connection.execute(text(insert_heartbeat.format(2)))

    await migrate.upgrade(empty_engine)
    assert await migrate.current_revision(empty_engine) == ALERT_OUTBOX
    await migrate.run_command(empty_engine, command.check)


async def test_the_outbox_rejects_negative_attempts(empty_engine: AsyncEngine):
    await migrate.upgrade(empty_engine)

    with pytest.raises(IntegrityError, match="ck_alert_outbox_attempts_nonneg"):
        await _insert_outbox(empty_engine, attempts=-1)
