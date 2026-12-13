"""Tests for ``pulseops incident`` (ARCHITECTURE §11): output, ``--json`` and exit codes (§9.1).

Incidents are only opened by scheduled probes (the worker, #8), so these tests seed them
directly into the migrated database the CLI uses.
"""

import asyncio
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from typer.testing import CliRunner, Result

from pulseops.cli.main import app
from pulseops.core.config import Settings
from pulseops.db.engine import create_engine, create_session_factory
from pulseops.db.models import Incident
from pulseops.domain.enums import IncidentStatus
from pulseops.schemas.common import Page
from pulseops.schemas.incidents import IncidentRead
from pulseops.schemas.monitors import MonitorRead

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
OPENED = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def _plain(text: str) -> str:
    """Strip ANSI escapes so assertions hold when CI sets FORCE_COLOR."""
    return _ANSI.sub("", text)


@dataclass(frozen=True, slots=True)
class Cli:
    runner: CliRunner
    database_url: str

    def invoke(self, *args: str) -> Result:
        return self.runner.invoke(app, list(args))


@pytest.fixture
def cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Cli:
    """A runner on a migrated SQLite file, away from any developer ``.env``."""
    monkeypatch.chdir(tmp_path)
    url = f"sqlite:///{(tmp_path / 'cli.db').as_posix()}"
    monkeypatch.setenv("PULSEOPS_DATABASE_URL", url)
    cli = Cli(CliRunner(), url)
    upgraded = cli.invoke("db", "upgrade")
    assert upgraded.exit_code == 0, upgraded.output
    return cli


def _add_monitor(cli: Cli, name: str) -> MonitorRead:
    result = cli.invoke("monitor", "add", name, f"https://{name}.example.test/", "--json")
    assert result.exit_code == 0, result.output
    return MonitorRead.model_validate_json(result.stdout)


def _seed_incident(
    cli: Cli, monitor: MonitorRead, *, opened_at: datetime = OPENED, resolved: bool = False
) -> uuid.UUID:
    """Insert one incident for ``monitor`` and return its id."""
    incident = Incident(
        monitor_id=monitor.id,
        title=f"{monitor.name} is down: status_mismatch",
        opened_at=opened_at,
        failed_probe_count=3,
        last_error="Unexpected status 500; expected 200",
        status=IncidentStatus.RESOLVED if resolved else IncidentStatus.OPEN,
        resolved_at=opened_at + timedelta(minutes=5) if resolved else None,
    )

    async def _insert() -> None:
        engine = create_engine(Settings(_env_file=None, database_url=cli.database_url))
        try:
            async with create_session_factory(engine)() as session, session.begin():
                session.add(incident)
        finally:
            await engine.dispose()

    asyncio.run(_insert())
    return incident.id


def _list(cli: Cli, *options: str) -> Page[IncidentRead]:
    result = cli.invoke("incident", "list", "--json", *options)
    assert result.exit_code == 0, result.output
    return Page[IncidentRead].model_validate_json(result.stdout)


@pytest.fixture
def seeded(cli: Cli) -> dict[str, uuid.UUID]:
    """alpha: one resolved and one open incident; bravo: one open incident."""
    alpha, bravo = _add_monitor(cli, "alpha"), _add_monitor(cli, "bravo")
    return {
        "alpha_resolved": _seed_incident(cli, alpha, resolved=True),
        "alpha_open": _seed_incident(cli, alpha, opened_at=OPENED + timedelta(hours=1)),
        "bravo_open": _seed_incident(cli, bravo, opened_at=OPENED + timedelta(hours=2)),
    }


# --- list ----------------------------------------------------------------------------------


def test_list_prints_open_first_then_newest(cli: Cli, seeded: dict[str, uuid.UUID]):
    page = _list(cli)

    assert [item.id for item in page.items] == [
        seeded["bravo_open"],
        seeded["alpha_open"],
        seeded["alpha_resolved"],
    ]
    assert page.total == 3


def test_list_filters_open_and_by_monitor(cli: Cli, seeded: dict[str, uuid.UUID]):
    assert [i.id for i in _list(cli, "--open").items] == [
        seeded["bravo_open"],
        seeded["alpha_open"],
    ]
    assert [i.id for i in _list(cli, "--monitor", "alpha").items] == [
        seeded["alpha_open"],
        seeded["alpha_resolved"],
    ]
    assert [i.id for i in _list(cli, "--open", "--monitor", "alpha").items] == [
        seeded["alpha_open"]
    ]


def test_list_renders_a_table(
    cli: Cli, seeded: dict[str, uuid.UUID], monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.setenv("COLUMNS", "120")  # Rich reads the width at print time

    result = cli.invoke("incident", "list")

    assert result.exit_code == 0, result.output
    output = _plain(result.stdout)
    assert str(seeded["bravo_open"]) in output
    assert "bravo is down: status_mismatch" in output
    assert "2026-01-01T14:00:00Z" in output
    assert "Showing 1-3 of 3 incidents." in output


def test_list_keeps_full_ids_on_a_narrow_terminal(cli: Cli, seeded: dict[str, uuid.UUID]):
    result = cli.invoke("incident", "list")  # CliRunner: 80 columns

    assert result.exit_code == 0, result.output
    output = _plain(result.stdout)
    assert all(str(incident_id) in output for incident_id in seeded.values())


def test_list_of_an_unknown_monitor_exits_3(cli: Cli):
    result = cli.invoke("incident", "list", "--monitor", "nope")

    assert result.exit_code == 3
    assert "(monitor_not_found)" in _plain(result.stderr)


# --- show ----------------------------------------------------------------------------------


def test_show_prints_the_incident(cli: Cli, seeded: dict[str, uuid.UUID]):
    incident_id = seeded["alpha_open"]

    as_json = cli.invoke("incident", "show", str(incident_id), "--json")
    as_table = cli.invoke("incident", "show", str(incident_id))

    assert as_json.exit_code == 0, as_json.output
    incident = IncidentRead.model_validate_json(as_json.stdout)
    assert incident.id == incident_id
    assert incident.status is IncidentStatus.OPEN
    assert as_table.exit_code == 0, as_table.output
    table = _plain(as_table.stdout)
    assert "alpha is down: status_mismatch" in table
    assert "Unexpected status 500; expected 200" in table


def test_show_unknown_incident_exits_3(cli: Cli):
    result = cli.invoke("incident", "show", str(uuid.uuid4()))

    assert result.exit_code == 3
    assert "(incident_not_found)" in _plain(result.stderr)


def test_show_rejects_a_malformed_id_as_usage_error(cli: Cli):
    assert cli.invoke("incident", "show", "not-a-uuid").exit_code == 2


# --- ack -----------------------------------------------------------------------------------


def test_ack_acknowledges_an_open_incident_idempotently(cli: Cli, seeded: dict[str, uuid.UUID]):
    incident_id = str(seeded["bravo_open"])

    first = cli.invoke("incident", "ack", incident_id)
    second = cli.invoke("incident", "ack", incident_id, "--json")

    assert first.exit_code == 0, first.output
    assert _plain(first.stdout) == f"Incident {incident_id} is acknowledged.\n"
    assert second.exit_code == 0, second.output
    acknowledged = IncidentRead.model_validate_json(second.stdout)
    assert acknowledged.acknowledged_at is not None


def test_ack_of_a_resolved_incident_exits_4(cli: Cli, seeded: dict[str, uuid.UUID]):
    result = cli.invoke("incident", "ack", str(seeded["alpha_resolved"]))

    assert result.exit_code == 4
    assert "(incident_resolved)" in _plain(result.stderr)
