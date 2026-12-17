"""Tests for ``pulseops alert`` (ARCHITECTURE §11, issue #50): output, ``--json`` and exit codes.

``alert test`` posts to a respx route (no real network). The webhook answers 2xx or 4xx only,
which are never retried, so no test waits on a real backoff.
"""

import asyncio
import json
import re
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner, Result

from pulseops.cli.main import app
from pulseops.core.config import Settings, get_settings
from pulseops.db.engine import create_engine, create_session_factory
from pulseops.db.models import AlertDelivery
from pulseops.domain.enums import AlertDeliveryStatus, AlertEvent, Severity
from pulseops.schemas.alerts import AlertDeliveryRead
from pulseops.schemas.common import Page

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
CREATED = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
WEBHOOK_URL = "https://hooks.example.test/api/webhooks/123/secret-path-token"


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
    monkeypatch.delenv("PULSEOPS_ALERT_WEBHOOK_URL", raising=False)
    url = f"sqlite:///{(tmp_path / 'cli.db').as_posix()}"
    monkeypatch.setenv("PULSEOPS_DATABASE_URL", url)
    cli = Cli(CliRunner(), url)
    upgraded = cli.invoke("db", "upgrade")
    assert upgraded.exit_code == 0, upgraded.output
    return cli


@pytest.fixture
def webhook(cli: Cli, monkeypatch: pytest.MonkeyPatch) -> Iterator[respx.MockRouter]:
    """Configure ``PULSEOPS_ALERT_WEBHOOK_URL`` and mock every outbound request."""
    monkeypatch.setenv("PULSEOPS_ALERT_WEBHOOK_URL", WEBHOOK_URL)
    get_settings.cache_clear()  # the `cli` fixture's `db upgrade` cached the old settings
    with respx.mock(assert_all_mocked=True, assert_all_called=False) as mock:
        yield mock


def _seed(cli: Cli, *rows: AlertDelivery) -> None:
    async def _insert() -> None:
        engine = create_engine(Settings(_env_file=None, database_url=cli.database_url))
        try:
            async with create_session_factory(engine)() as session, session.begin():
                session.add_all(rows)
        finally:
            await engine.dispose()

    asyncio.run(_insert())


def _delivery(minutes_ago: int, status: AlertDeliveryStatus) -> AlertDelivery:
    created_at = CREATED - timedelta(minutes=minutes_ago)
    delivered = status is AlertDeliveryStatus.DELIVERED
    return AlertDelivery(
        id=uuid.uuid4(),
        event_type=AlertEvent.INCIDENT_OPENED,
        severity=Severity.CRITICAL,
        title="payments-api is down: [bold]timeout[/bold]",
        monitor_name="payments-api",
        status=status,
        attempts=1 if delivered else 3,
        http_status=204 if delivered else 503,
        error_summary=None if delivered else "HTTP 503 Service Unavailable",
        created_at=created_at,
        completed_at=created_at + timedelta(seconds=3),
    )


# --- alert test --------------------------------------------------------------------------------


def test_alert_test_without_a_webhook_exits_4(cli: Cli):
    result = cli.invoke("alert", "test")

    assert result.exit_code == 4
    output = _plain(result.output)
    assert "webhook_not_configured" in output
    assert "PULSEOPS_ALERT_WEBHOOK_URL" in output


def test_alert_test_delivers_and_exits_0(cli: Cli, webhook: respx.MockRouter):
    route = webhook.post(WEBHOOK_URL).mock(return_value=httpx.Response(204))

    result = cli.invoke("alert", "test", "--json")

    assert result.exit_code == 0, result.output
    delivery = AlertDeliveryRead.model_validate_json(result.stdout)
    assert delivery.event_type is AlertEvent.TEST
    assert delivery.status is AlertDeliveryStatus.DELIVERED
    assert (delivery.attempts, delivery.http_status) == (1, 204)
    assert json.loads(route.calls.last.request.content)["event"] == "alert.test"
    listed = cli.invoke("alert", "deliveries", "--json")
    assert Page[AlertDeliveryRead].model_validate_json(listed.stdout).items == [delivery]


def test_alert_test_prints_the_delivery_as_a_table(cli: Cli, webhook: respx.MockRouter):
    webhook.post(WEBHOOK_URL).mock(return_value=httpx.Response(200))

    result = cli.invoke("alert", "test")

    assert result.exit_code == 0, result.output
    output = _plain(result.output)
    for text in ("alert.test", "PulseOps test alert", "delivered", "200"):
        assert text in output


def test_a_failed_test_alert_exits_10_and_is_still_recorded(cli: Cli, webhook: respx.MockRouter):
    route = webhook.post(WEBHOOK_URL).mock(return_value=httpx.Response(403))

    result = cli.invoke("alert", "test", "--json")

    assert result.exit_code == 10
    assert route.call_count == 1  # a 403 is not retried
    delivery = AlertDeliveryRead.model_validate_json(result.stdout)
    assert delivery.status is AlertDeliveryStatus.FAILED
    assert delivery.error_summary == "HTTP 403 Forbidden"
    assert "secret-path-token" not in result.output
    failed = cli.invoke("alert", "deliveries", "--status", "failed", "--json")
    assert Page[AlertDeliveryRead].model_validate_json(failed.stdout).total == 1


# --- alert deliveries -------------------------------------------------------------------------


def test_deliveries_lists_newest_first_with_status_filter_and_limit(cli: Cli):
    rows = [
        _delivery(1, AlertDeliveryStatus.DELIVERED),
        _delivery(2, AlertDeliveryStatus.FAILED),
        _delivery(3, AlertDeliveryStatus.DELIVERED),
    ]
    _seed(cli, *rows)

    everything = cli.invoke("alert", "deliveries", "--json")
    failed = cli.invoke("alert", "deliveries", "--status", "failed", "--json")
    limited = cli.invoke("alert", "deliveries", "--limit", "1", "--offset", "1", "--json")

    page = Page[AlertDeliveryRead].model_validate_json(everything.stdout)
    assert (page.total, page.limit) == (3, 25)
    assert [item.id for item in page.items] == [row.id for row in rows]
    assert [
        item.id for item in Page[AlertDeliveryRead].model_validate_json(failed.stdout).items
    ] == [rows[1].id]
    one = Page[AlertDeliveryRead].model_validate_json(limited.stdout)
    assert (one.total, one.offset, [item.id for item in one.items]) == (3, 1, [rows[1].id])


def test_deliveries_renders_a_table_without_parsing_markup(cli: Cli):
    _seed(
        cli, _delivery(1, AlertDeliveryStatus.DELIVERED), _delivery(2, AlertDeliveryStatus.FAILED)
    )

    result = cli.invoke("alert", "deliveries")

    assert result.exit_code == 0, result.output
    output = _plain(result.output)
    for header in ("Time", "Event", "Monitor", "Status", "Attempts", "HTTP", "Detail"):
        assert header in output
    words = output.split()
    assert {"503", "204", "delivered", "failed"} <= set(words)
    # A title is data, never Rich markup (CliRunner's 80 columns may wrap it).
    assert "[bold]" in output
    assert "Showing 1-2 of 2 deliveries." in output


def test_deliveries_on_an_empty_history(cli: Cli):
    result = cli.invoke("alert", "deliveries")

    assert result.exit_code == 0, result.output
    assert "Showing 0-0 of 0 deliveries." in _plain(result.output)


@pytest.mark.parametrize(
    "args", [("--status", "sent"), ("--limit", "0"), ("--limit", "201"), ("--offset", "-1")]
)
def test_deliveries_rejects_bad_options_as_usage_errors(cli: Cli, args: tuple[str, str]):
    assert cli.invoke("alert", "deliveries", *args).exit_code == 2


def test_deliveries_on_an_unmigrated_database_exits_8(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PULSEOPS_DATABASE_URL", f"sqlite:///{(tmp_path / 'empty.db').as_posix()}")

    result = CliRunner().invoke(app, ["alert", "deliveries"])

    assert result.exit_code == 8
    assert "database_unavailable" in _plain(result.output)
