"""``unit_of_work``: one transaction per service call, driver errors mapped (§6.5, §9.3)."""

from pathlib import Path

import pytest
from sqlalchemy import text

from pulseops.core.config import Settings
from pulseops.core.errors import DatabaseUnavailableError
from pulseops.db.engine import create_engine, create_session_factory
from pulseops.services.unit_of_work import unit_of_work


async def test_a_driver_operational_error_raises_database_unavailable(tmp_path: Path):
    # An unmigrated SQLite file: the query fails with OperationalError ("no such table") on a
    # connection that opened fine (see the matching MonitorService test for why).
    unmigrated = tmp_path / "unmigrated.db"
    engine = create_engine(
        Settings(_env_file=None, database_url=f"sqlite:///{unmigrated.as_posix()}")
    )
    try:
        with pytest.raises(DatabaseUnavailableError) as exc:
            async with unit_of_work(create_session_factory(engine)) as session:
                await session.execute(text("SELECT id FROM incidents"))
    finally:
        await engine.dispose()

    assert exc.value.code == "database_unavailable"
    assert "no such table" in exc.value.detail
