"""Tests for ``pulseops monitor`` (ARCHITECTURE §11): output, ``--json`` and exit codes (§9.1)."""

import json
import re
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner, Result

from pulseops.cli.main import app
from pulseops.domain.enums import HttpMethod, MonitorStatus, ProbeOutcome, ProbeTrigger
from pulseops.schemas.common import Page
from pulseops.schemas.monitors import MonitorRead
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
