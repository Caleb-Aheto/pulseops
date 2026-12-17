"""Tests for ``pulseops monitor`` (ARCHITECTURE §11): output, ``--json`` and exit codes (§9.1)."""

import asyncio
import json
import re
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner, Result

from pulseops.cli.main import app
from pulseops.core.clock import utcnow
from pulseops.core.config import get_settings
from pulseops.db.engine import create_engine, create_session_factory
from pulseops.db.models import Incident, Monitor, ProbeRun
from pulseops.domain.enums import (
    HttpMethod,
    MonitorStatus,
    ProbeOutcome,
    ProbeTrigger,
    TlsAlertLevel,
    UptimeWindow,
)
from pulseops.schemas.common import Page
from pulseops.schemas.monitors import MonitorDetail, MonitorRead
from pulseops.schemas.probes import ProbeRunRead

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _plain(text: str) -> str:
    """Strip ANSI escapes so assertions hold when CI sets FORCE_COLOR."""
    return _ANSI.sub("", text)


@pytest.fixture
def runner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> CliRunner:
    """A runner on a migrated SQLite file, away from any developer ``.env``."""
    monkeypatch.chdir(tmp_path)
    database = tmp_path / "cli.db"
    monkeypatch.setenv("PULSEOPS_DATABASE_URL", f"sqlite:///{database.as_posix()}")
    runner = CliRunner()
    upgraded = runner.invoke(app, ["db", "upgrade"])
    assert upgraded.exit_code == 0, upgraded.output
    return runner


def _invoke(runner: CliRunner, *args: str, stdin: str | None = None) -> Result:
    return runner.invoke(app, ["monitor", *args], input=stdin)


def _add(runner: CliRunner, name: str, *options: str) -> MonitorRead:
    result = _invoke(runner, "add", name, f"https://{name}.example.test/health", "--json", *options)
    assert result.exit_code == 0, result.output
    return MonitorRead.model_validate_json(result.stdout)


def _show(runner: CliRunner, name: str) -> MonitorRead:
    result = _invoke(runner, "show", name, "--json")
    assert result.exit_code == 0, result.output
    return MonitorRead.model_validate_json(result.stdout)


def _list(runner: CliRunner, *options: str) -> Page[MonitorRead]:
    result = _invoke(runner, "list", "--json", *options)
    assert result.exit_code == 0, result.output
    return Page[MonitorRead].model_validate_json(result.stdout)


# --- add --------------------------------------------------------------------------------


def test_add_creates_a_monitor_with_every_option(runner: CliRunner):
    result = _invoke(
        runner,
        "add",
        "payments-api",
        "https://payments.example.test/health",
        "--method",
        "GET",
        "--expect",
        "200",
        "--expect",
        "204",
        "--keyword",
        "healthy",
        "--interval",
        "30",
        "--timeout",
        "2.5",
        "--no-follow-redirects",
        "--no-verify-tls",
        "--failure-threshold",
        "5",
        "--recovery-threshold",
        "1",
        "--reopen-cooldown",
        "0",
        "--disabled",
    )

    assert result.exit_code == 0, result.output
    assert re.fullmatch(
        r"Created monitor 'payments-api' \([0-9a-f-]{36}\)\.\n", _plain(result.stdout)
    )
    monitor = _show(runner, "payments-api")
    assert monitor.url == "https://payments.example.test/health"
    assert monitor.method is HttpMethod.GET
    assert monitor.expected_status_codes == [200, 204]
    assert monitor.keyword == "healthy"
    assert (monitor.interval_seconds, monitor.timeout_seconds) == (30, 2.5)
    assert (monitor.follow_redirects, monitor.verify_tls) == (False, False)
    assert (monitor.failure_threshold, monitor.recovery_threshold) == (5, 1)
    assert monitor.reopen_cooldown_seconds == 0
    assert monitor.enabled is False


def test_add_without_options_uses_the_schema_defaults(runner: CliRunner):
    monitor = _add(runner, "payments-api")

    assert monitor.method is HttpMethod.GET
    assert monitor.expected_status_codes == [200]
    assert (monitor.interval_seconds, monitor.timeout_seconds) == (60, 10.0)
    assert monitor.enabled is True
    assert monitor.status is MonitorStatus.UNKNOWN


def test_add_a_duplicate_name_exits_4(runner: CliRunner):
    _add(runner, "payments-api")

    result = _invoke(runner, "add", "payments-api", "https://other.example.test/")

    assert result.exit_code == 4
    assert "(monitor_name_taken)" in _plain(result.stderr)
    assert result.stdout == ""


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["Bad_Name", "https://svc.example.test/"], "name: String should match pattern"),
        (["svc", "ftp://files.example.test/"], "url: url scheme must be http or https"),
        (["svc", "https://svc.example.test/", "--interval", "5"], "interval_seconds"),
        (
            ["svc", "https://svc.example.test/", "--interval", "10", "--timeout", "10"],
            "timeout_seconds must be lower than interval_seconds",
        ),
        (
            ["svc", "https://svc.example.test/", "--method", "HEAD", "--keyword", "ok"],
            "keyword requires method GET",
        ),
        (
            ["svc", "https://svc.example.test/", "--expect", "200", "--expect", "200"],
            "must not contain duplicates",
        ),
        (["svc", "https://svc.example.test/", "--expect", "600"], "expected_status_codes.0"),
    ],
)
def test_add_with_invalid_input_exits_5(runner: CliRunner, args: list[str], message: str):
    result = _invoke(runner, "add", *args)

    assert result.exit_code == 5, result.output
    stderr = _plain(result.stderr)
    assert stderr.startswith("Error: Invalid input: ")
    assert message in stderr
    assert "(validation_error)" in stderr
    assert _list(runner).total == 0


def test_add_rejects_userinfo_without_echoing_the_credentials(runner: CliRunner):
    result = _invoke(runner, "add", "svc", "https://admin:s3cret-pw@svc.example.test/")

    assert result.exit_code == 5
    assert "must not contain userinfo" in _plain(result.stderr)
    assert "s3cret-pw" not in _plain(result.output)


# --- list -------------------------------------------------------------------------------


def test_list_json_validates_as_a_page_of_monitors(runner: CliRunner):
    for name in ("charlie", "alpha", "bravo"):
        _add(runner, name)

    result = _invoke(runner, "list", "--json")

    assert result.exit_code == 0, result.output
    page = Page[MonitorRead].model_validate_json(result.stdout)
    assert [monitor.name for monitor in page.items] == ["alpha", "bravo", "charlie"]
    assert (page.total, page.limit, page.offset) == (3, 50, 0)
    assert set(json.loads(result.stdout)) == {"items", "total", "limit", "offset"}


def test_list_filters_and_pages(runner: CliRunner):
    for name in ("alpha", "bravo", "charlie"):
        _add(runner, name)
    _add(runner, "delta", "--disabled")

    assert [m.name for m in _list(runner, "--disabled").items] == ["delta"]
    assert [m.name for m in _list(runner, "--enabled").items] == ["alpha", "bravo", "charlie"]
    assert _list(runner, "--status", "down").total == 0
    assert _list(runner, "--status", "unknown").total == 4
    page = _list(runner, "--limit", "2", "--offset", "1")
    assert [m.name for m in page.items] == ["bravo", "charlie"]
    assert (page.total, page.limit, page.offset) == (4, 2, 1)


@pytest.mark.parametrize("options", [["--limit", "0"], ["--limit", "201"], ["--offset", "-1"]])
def test_list_rejects_out_of_range_paging_as_a_usage_error(runner: CliRunner, options: list[str]):
    assert _invoke(runner, "list", *options).exit_code == 2


def test_list_prints_a_table_and_the_paging_position(runner: CliRunner):
    _add(runner, "alpha")
    _add(runner, "bravo", "--disabled")

    result = _invoke(runner, "list")

    assert result.exit_code == 0, result.output
    output = _plain(result.stdout)
    assert "alpha" in output
    assert "bravo" in output
    assert "unknown" in output
    assert output.rstrip().endswith("Showing 1-2 of 2 monitors.")


def test_list_on_an_empty_database_says_so(runner: CliRunner):
    result = _invoke(runner, "list")

    assert result.exit_code == 0, result.output
    assert _plain(result.stdout).rstrip().endswith("Showing 0-0 of 0 monitors.")


def test_list_does_not_interpret_markup_in_names_or_urls(runner: CliRunner):
    result = _invoke(runner, "add", "svc", "https://svc.example.test/[bold]x[/bold]")
    assert result.exit_code == 0, result.output

    output = _plain(_invoke(runner, "show", "svc").stdout)

    assert "/[bold]x[/bold]" in output


# --- show -------------------------------------------------------------------------------


def test_show_prints_the_configuration_and_state(runner: CliRunner):
    created = _add(runner, "payments-api", "--keyword", "ok")

    result = _invoke(runner, "show", "payments-api")

    assert result.exit_code == 0, result.output
    output = _plain(result.stdout)
    for expected in (str(created.id), "https://payments-api.example.test/health", "ok", "60s"):
        assert expected in output
    assert re.search(r"Last probe\s+[|\u2502]\s+-\s", output)


def test_show_json_matches_the_created_monitor(runner: CliRunner):
    created = _add(runner, "payments-api")

    assert _show(runner, "payments-api") == created


def test_show_an_unknown_name_exits_3(runner: CliRunner):
    result = _invoke(runner, "show", "nope")

    assert result.exit_code == 3
    assert _plain(result.stderr) == "Error: Monitor 'nope' not found. (monitor_not_found)\n"
    assert result.stdout == ""


# --- update -----------------------------------------------------------------------------


def test_update_changes_only_the_given_fields(runner: CliRunner):
    created = _add(runner, "payments-api", "--keyword", "ok")

    result = _invoke(runner, "update", "payments-api", "--interval", "120", "--expect", "204")

    assert result.exit_code == 0, result.output
    assert _plain(result.stdout) == "Updated monitor 'payments-api'.\n"
    updated = _show(runner, "payments-api")
    assert (updated.interval_seconds, updated.expected_status_codes) == (120, [204])
    assert updated.keyword == created.keyword
    assert updated.url == created.url


def test_update_renames_and_prints_json(runner: CliRunner):
    created = _add(runner, "payments-api")

    result = _invoke(runner, "update", "payments-api", "--rename", "payments-v2", "--json")

    assert result.exit_code == 0, result.output
    renamed = MonitorRead.model_validate_json(result.stdout)
    assert (renamed.id, renamed.name) == (created.id, "payments-v2")
    assert _invoke(runner, "show", "payments-api").exit_code == 3


def test_update_interval_below_the_current_timeout_exits_5(runner: CliRunner):
    _add(runner, "payments-api", "--interval", "60", "--timeout", "15")

    result = _invoke(runner, "update", "payments-api", "--interval", "10")

    assert result.exit_code == 5
    assert "timeout_seconds must be lower than interval_seconds" in _plain(result.stderr)
    assert _show(runner, "payments-api").interval_seconds == 60


def test_update_without_any_option_exits_5(runner: CliRunner):
    _add(runner, "payments-api")

    result = _invoke(runner, "update", "payments-api")

    assert result.exit_code == 5
    assert "(validation_error)" in _plain(result.stderr)


def test_update_clear_keyword_allows_switching_to_head(runner: CliRunner):
    _add(runner, "payments-api", "--keyword", "ok")

    result = _invoke(
        runner, "update", "payments-api", "--clear-keyword", "--method", "HEAD", "--json"
    )

    assert result.exit_code == 0, result.output
    updated = MonitorRead.model_validate_json(result.stdout)
    assert (updated.keyword, updated.method) == (None, HttpMethod.HEAD)


def test_update_clear_keyword_with_keyword_is_a_usage_error(runner: CliRunner):
    _add(runner, "payments-api")

    result = _invoke(runner, "update", "payments-api", "--clear-keyword", "--keyword", "ok")

    assert result.exit_code == 2
    assert "cannot be combined with --keyword" in _plain(result.output)


def test_update_to_a_taken_name_exits_4(runner: CliRunner):
    _add(runner, "alpha")
    _add(runner, "bravo")

    result = _invoke(runner, "update", "bravo", "--rename", "alpha")

    assert result.exit_code == 4
    assert "(monitor_name_taken)" in _plain(result.stderr)


def test_update_an_unknown_name_exits_3(runner: CliRunner):
    assert _invoke(runner, "update", "nope", "--interval", "30").exit_code == 3


# --- pause / resume ---------------------------------------------------------------------


def test_pause_and_resume_are_idempotent(runner: CliRunner):
    _add(runner, "payments-api")

    for _ in range(2):
        result = _invoke(runner, "pause", "payments-api")
        assert result.exit_code == 0, result.output
        assert _plain(result.stdout) == "Monitor 'payments-api' is paused.\n"
    assert _show(runner, "payments-api").enabled is False

    for _ in range(2):
        result = _invoke(runner, "resume", "payments-api", "--json")
        assert result.exit_code == 0, result.output
        assert MonitorRead.model_validate_json(result.stdout).enabled is True

    result = _invoke(runner, "resume", "payments-api")
    assert _plain(result.stdout) == "Monitor 'payments-api' is enabled.\n"
    assert _invoke(runner, "pause", "payments-api", "--json").exit_code == 0


@pytest.mark.parametrize("command", ["pause", "resume"])
def test_pause_and_resume_an_unknown_name_exit_3(runner: CliRunner, command: str):
    assert _invoke(runner, command, "nope").exit_code == 3


# --- remove -----------------------------------------------------------------------------


@pytest.mark.parametrize("flag", ["--yes", "-y"])
def test_remove_with_yes_deletes_without_asking(runner: CliRunner, flag: str):
    _add(runner, "payments-api")

    result = _invoke(runner, "remove", "payments-api", flag)

    assert result.exit_code == 0, result.output
    assert _plain(result.stdout) == "Removed monitor 'payments-api'.\n"
    assert _invoke(runner, "show", "payments-api").exit_code == 3


def test_remove_asks_for_confirmation_and_deletes_on_yes(runner: CliRunner):
    _add(runner, "payments-api")

    result = _invoke(runner, "remove", "payments-api", stdin="y\n")

    assert result.exit_code == 0, result.output
    assert "Delete monitor 'payments-api'" in result.stdout
    assert _list(runner).total == 0


def test_remove_declined_keeps_the_monitor(runner: CliRunner):
    _add(runner, "payments-api")

    result = _invoke(runner, "remove", "payments-api", stdin="n\n")

    assert result.exit_code == 1
    assert "Aborted" in _plain(result.output)
    assert _list(runner).total == 1


def test_remove_an_unknown_name_exits_3_without_asking(runner: CliRunner):
    result = _invoke(runner, "remove", "nope")

    assert result.exit_code == 3
    assert "Delete monitor" not in result.stdout


# --- database errors ----------------------------------------------------------------------


def test_monitor_commands_exit_8_on_a_database_operational_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # Not migrated, so the query raises OperationalError ("no such table") on a working
    # connection. A failed connect is avoided: aiosqlite 0.22 then stops its worker thread
    # without awaiting it, racing `asyncio.run`'s loop close (see the service test).
    monkeypatch.chdir(tmp_path)
    unmigrated = tmp_path / "unmigrated.db"
    monkeypatch.setenv("PULSEOPS_DATABASE_URL", f"sqlite:///{unmigrated.as_posix()}")

    result = CliRunner().invoke(app, ["monitor", "list"])

    assert result.exit_code == 8
    assert "(database_unavailable)" in _plain(result.stderr)
    assert "no such table" in _plain(result.stderr)
    assert result.stdout == ""


# --- check (manual probe) ------------------------------------------------------------------

CHECK_URL = "https://payments-api.example.test/health"


@pytest.fixture
def target() -> Iterator[respx.Route]:
    """The probed URL, mocked; no request ever reaches the network."""
    with respx.mock(assert_all_mocked=True, assert_all_called=False) as router:
        yield router.get(CHECK_URL).mock(return_value=httpx.Response(200))


def test_check_runs_a_manual_probe_and_prints_json(runner: CliRunner, target: respx.Route):
    monitor = _add(runner, "payments-api")

    result = _invoke(runner, "check", "payments-api", "--json")

    assert result.exit_code == 0, result.output
    run = ProbeRunRead.model_validate_json(result.stdout)
    assert run.monitor_id == monitor.id
    assert run.trigger is ProbeTrigger.MANUAL
    assert run.outcome is ProbeOutcome.SUCCESS
    assert run.status_code == 200
    assert target.call_count == 1
    # Manual probes never move the runtime state (ADR-5).
    assert _show(runner, "payments-api").last_probe_at is None


def test_check_prints_a_summary_line(runner: CliRunner, target: respx.Route):
    _add(runner, "payments-api")

    result = _invoke(runner, "check", "payments-api")

    assert result.exit_code == 0, result.output
    assert _plain(result.stdout).startswith("Probe of 'payments-api': success (HTTP 200) in ")


def test_check_exits_10_when_the_outcome_is_not_success(runner: CliRunner, target: respx.Route):
    _add(runner, "payments-api")
    target.mock(return_value=httpx.Response(503))

    result = _invoke(runner, "check", "payments-api")

    assert result.exit_code == 10
    stdout = _plain(result.stdout)
    assert "failure (HTTP 503, status_mismatch)" in stdout
    assert "Unexpected status 503; expected 200" in stdout


def test_check_within_the_cooldown_exits_6_unless_forced(runner: CliRunner, target: respx.Route):
    _add(runner, "payments-api")
    assert _invoke(runner, "check", "payments-api").exit_code == 0

    limited = _invoke(runner, "check", "payments-api")
    forced = _invoke(runner, "check", "payments-api", "--force", "--json")

    assert limited.exit_code == 6
    assert "(manual_probe_cooldown)" in _plain(limited.stderr)
    assert forced.exit_code == 0, forced.output
    assert ProbeRunRead.model_validate_json(forced.stdout).trigger is ProbeTrigger.MANUAL
    assert target.call_count == 2


def test_check_unknown_monitor_exits_3(runner: CliRunner, target: respx.Route):
    result = _invoke(runner, "check", "nope")

    assert result.exit_code == 3
    assert "(monitor_not_found)" in _plain(result.stderr)
    assert target.call_count == 0


# --- show: latest probe runs and 24 h uptime ------------------------------------------------


def _seed(*rows: ProbeRun | Incident) -> None:
    """Insert ``rows`` into the runner's database (``PULSEOPS_DATABASE_URL``)."""

    async def _insert() -> None:
        engine = create_engine(get_settings())
        try:
            async with create_session_factory(engine)() as session, session.begin():
                session.add_all(rows)
        finally:
            await engine.dispose()

    asyncio.run(_insert())


def _history_run(
    monitor: MonitorRead,
    ago: timedelta,
    *,
    duration_ms: int = 100,
    outcome: ProbeOutcome = ProbeOutcome.SUCCESS,
    trigger: ProbeTrigger = ProbeTrigger.SCHEDULED,
) -> ProbeRun:
    started_at = utcnow() - ago
    failed = outcome is not ProbeOutcome.SUCCESS
    return ProbeRun(
        monitor_id=monitor.id,
        trigger=trigger,
        started_at=started_at,
        finished_at=started_at + timedelta(milliseconds=duration_ms),
        duration_ms=duration_ms,
        outcome=outcome,
        status_code=503 if failed else 200,
        error_type="status_mismatch" if failed else None,
    )


def _seed_history(monitor: MonitorRead) -> None:
    """11 scheduled runs (one failure), 1 manual run and one open incident, all within 24 h."""
    _seed(
        *(
            _history_run(monitor, timedelta(minutes=minutes), duration_ms=minutes * 10)
            for minutes in range(2, 12)
        ),
        _history_run(monitor, timedelta(minutes=1), outcome=ProbeOutcome.FAILURE),
        _history_run(
            monitor, timedelta(seconds=30), duration_ms=9_999, trigger=ProbeTrigger.MANUAL
        ),
        Incident(
            monitor_id=monitor.id,
            title="payments-api is down: status_mismatch",
            opened_at=utcnow() - timedelta(hours=1),
        ),
    )


def test_show_prints_latest_probe_runs_and_24h_uptime_panels(runner: CliRunner):
    monitor = _add(runner, "payments-api")
    _seed_history(monitor)

    result = _invoke(runner, "show", "payments-api")

    assert result.exit_code == 0, result.output
    output = _plain(result.stdout)
    assert "Latest 10 probe runs" in output
    assert "24 h uptime" in output
    assert re.search(r"Uptime\s+[|│]\s+90\.909 %", output)
    assert re.search(r"Scheduled probes\s+[|│]\s+10 successful of 11", output)
    assert re.search(r"p50 / p95 / p99\s+[|│]\s+60 / 110 / 110 ms", output)
    assert re.search(r"Incidents\s+[|│]\s+1\s", output)
    assert "manual" in output
    assert "503 status_mismatch" in output
    assert "9999 ms" in output  # the manual run is listed, but not in the latency figures
    assert max(len(line) for line in output.splitlines()) <= 80
    assert "\u2026" not in output  # nothing truncated


def test_show_without_history_prints_empty_panels(runner: CliRunner):
    _add(runner, "payments-api")

    result = _invoke(runner, "show", "payments-api")

    assert result.exit_code == 0, result.output
    output = _plain(result.stdout)
    assert "Latest 10 probe runs: none yet." in output
    assert re.search(r"Uptime\s+[|│]\s+-\s", output)
    assert re.search(r"p50 / p95 / p99\s+[|│]\s+-\s", output)
    assert re.search(r"Downtime\s+[|│]\s+0s", output)


def test_show_json_includes_latest_probe_runs_and_24h_uptime(runner: CliRunner):
    monitor = _add(runner, "payments-api")
    _seed_history(monitor)

    result = _invoke(runner, "show", "payments-api", "--json")

    assert result.exit_code == 0, result.output
    detail = MonitorDetail.model_validate_json(result.stdout)
    assert MonitorRead.model_validate(detail.model_dump()) == monitor
    assert len(detail.latest_probe_runs) == 10
    assert detail.latest_probe_runs[0].trigger is ProbeTrigger.MANUAL
    assert detail.latest_probe_runs[1].outcome is ProbeOutcome.FAILURE
    uptime = detail.uptime
    assert uptime.monitor_id == monitor.id
    assert uptime.window is UptimeWindow.ONE_DAY
    assert uptime.end - uptime.start == timedelta(hours=24)
    assert (uptime.total_probes, uptime.successful_probes) == (11, 10)
    assert uptime.uptime_pct == 90.909
    assert uptime.latency_ms is not None
    assert (uptime.latency_ms.p50, uptime.latency_ms.p99) == (60, 110)
    assert uptime.incident_count == 1
    assert 3_600 <= uptime.downtime_seconds < 3_700
    raw = json.loads(result.stdout)
    assert raw["uptime"]["window"] == "24h"
    assert set(raw["uptime"]["latency_ms"]) == {"p50", "p95", "p99"}


def test_show_json_without_history_has_null_uptime_and_latency(runner: CliRunner):
    _add(runner, "payments-api")

    raw = json.loads(_invoke(runner, "show", "payments-api", "--json").stdout)

    assert raw["latest_probe_runs"] == []
    assert raw["uptime"]["uptime_pct"] is None
    assert raw["uptime"]["latency_ms"] is None
    assert raw["uptime"]["total_probes"] == 0


def test_show_fits_the_longest_probe_result_in_80_columns(runner: CliRunner):
    monitor = _add(runner, "payments-api")
    redirected = _history_run(
        monitor, timedelta(minutes=1), duration_ms=60_000, outcome=ProbeOutcome.FAILURE
    )
    redirected.status_code, redirected.error_type = 301, "too_many_redirects"
    unreachable = _history_run(monitor, timedelta(minutes=2), outcome=ProbeOutcome.ERROR)
    unreachable.status_code, unreachable.error_type = None, "connect_error"
    _seed(redirected, unreachable)

    result = _invoke(runner, "show", "payments-api")

    assert result.exit_code == 0, result.output
    output = _plain(result.stdout)
    assert "60000 ms" in output
    assert "301 too_many_redirects" in output
    assert re.search(r"[|│] connect_error\s", output)
    assert max(len(line) for line in output.splitlines()) <= 80
    assert "\u2026" not in output  # nothing truncated


# --- show: TLS certificate (#48) ----------------------------------------------------------------


def _set_tls(monitor: MonitorRead, expires_in: timedelta, level: TlsAlertLevel) -> datetime:
    """Write the TLS state the probe pipeline would (§7.3) and return the expiry."""
    expires_at = utcnow().replace(microsecond=0) + expires_in

    async def _update() -> None:
        engine = create_engine(get_settings())
        try:
            async with create_session_factory(engine)() as session, session.begin():
                row = await session.get(Monitor, monitor.id)
                assert row is not None
                row.tls_expires_at = expires_at
                row.tls_alert_level = level
        finally:
            await engine.dispose()

    asyncio.run(_update())
    return expires_at


def test_show_prints_the_tls_expiry_and_alert_level(runner: CliRunner):
    monitor = _add(runner, "payments-api")
    expires_at = _set_tls(monitor, timedelta(days=5), TlsAlertLevel.CRITICAL)

    result = _invoke(runner, "show", "payments-api")

    assert result.exit_code == 0, result.output
    output = _plain(result.stdout)
    stamp = expires_at.isoformat().replace("+00:00", "Z")
    assert re.search(rf"TLS expires\s+[|\u2502]\s+{re.escape(stamp)}", output)
    assert re.search(r"TLS alert level\s+[|\u2502]\s+critical", output)


def test_show_without_a_known_certificate_prints_dashes(runner: CliRunner):
    _add(runner, "payments-api")

    output = _plain(_invoke(runner, "show", "payments-api").stdout)

    assert re.search(r"TLS expires\s+[|\u2502]\s+-\s", output)
    assert re.search(r"TLS alert level\s+[|\u2502]\s+none", output)


def test_show_json_includes_the_tls_fields(runner: CliRunner):
    monitor = _add(runner, "payments-api")
    expires_at = _set_tls(monitor, timedelta(days=10), TlsAlertLevel.WARNING)

    result = _invoke(runner, "show", "payments-api", "--json")

    assert result.exit_code == 0, result.output
    raw = json.loads(result.stdout)
    assert raw["tls_expires_at"] == expires_at.isoformat().replace("+00:00", "Z")
    assert raw["tls_alert_level"] == "warning"
    detail = MonitorDetail.model_validate_json(result.stdout)
    assert detail.tls_expires_at == expires_at
    assert detail.tls_alert_level is TlsAlertLevel.WARNING
