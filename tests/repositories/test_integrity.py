"""Tests for resolving the constraint name behind an ``IntegrityError`` (ARCHITECTURE §9.3)."""

import pytest
from sqlalchemy.exc import IntegrityError

from pulseops.db.base import Base
from pulseops.repositories.integrity import violated_constraint


class _AsyncpgUniqueViolationError(Exception):
    """Stands in for ``asyncpg.UniqueViolationError``, which carries ``constraint_name``."""

    constraint_name = "uq_monitors_name"


def _integrity_error(orig: BaseException | None) -> IntegrityError:
    return IntegrityError("INSERT INTO monitors ...", {}, orig)


def test_reads_the_constraint_name_postgres_reports():
    adapted = Exception("duplicate key value violates unique constraint")
    adapted.__cause__ = _AsyncpgUniqueViolationError()

    assert violated_constraint(_integrity_error(adapted), Base.metadata) == "uq_monitors_name"


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("UNIQUE constraint failed: monitors.name", "uq_monitors_name"),
        ("UNIQUE constraint failed: incidents.monitor_id", "uq_incidents_one_open_per_monitor"),
        ("UNIQUE constraint failed: monitors.url", None),
        ("UNIQUE constraint failed: no_such_table.name", None),
        ("UNIQUE constraint failed: monitors.name, incidents.monitor_id", None),
        ("CHECK constraint failed: ck_monitors_interval_range", None),
        ("FOREIGN KEY constraint failed", None),
    ],
)
def test_maps_sqlite_unique_columns_to_the_named_constraint(message: str, expected: str | None):
    error = _integrity_error(Exception(message))

    assert violated_constraint(error, Base.metadata) == expected


def test_returns_none_without_a_driver_error():
    assert violated_constraint(_integrity_error(None), Base.metadata) is None
