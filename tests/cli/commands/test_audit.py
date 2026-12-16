"""Tests for ``pulseops audit`` (ARCHITECTURE §11): output, ``--json`` and exit codes (§9.1)."""

import asyncio
import json
import re
import signal
import uuid
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner, Result

from pulseops.cli.commands import audit as audit_command
from pulseops.cli.main import app
from pulseops.core.config import get_settings
from pulseops.domain.enums import AuditStatus, LogFormat, Severity
from pulseops.schemas.audits import AuditReportRead, AuditReportSummary
from pulseops.schemas.common import Page
from pulseops.schemas.monitors import MonitorRead

_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "logs"
NGINX_LOG = FIXTURES / "nginx_combined.log"
NGINX_GOLDEN = FIXTURES / "nginx_combined.golden.json"


def _plain(text: str) -> str:
    """Strip ANSI escapes so assertions hold when CI sets FORCE_COLOR."""
    return _ANSI.sub("", text)


@dataclass(frozen=True, slots=True)
class Cli:
    runner: CliRunner
    tmp_path: Path

    def invoke(self, *args: str) -> Result:
        return self.runner.invoke(app, list(args))

    def write(self, name: str, data: bytes) -> Path:
        path = self.tmp_path / name
        path.write_bytes(data)
        return path


@pytest.fixture
def cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Cli:
    """A runner on a migrated SQLite file, away from any developer ``.env``."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PULSEOPS_DATABASE_URL", f"sqlite:///{(tmp_path / 'cli.db').as_posix()}")
    monkeypatch.setenv("COLUMNS", "160")  # Rich reads the width at print time
    cli = Cli(CliRunner(), tmp_path)
    upgraded = cli.invoke("db", "upgrade")
    assert upgraded.exit_code == 0, upgraded.output
    return cli


def _clean_jsonl(cli: Cli) -> Path:
    """A small log that fires no rule."""
    return cli.write("clean.jsonl", b'{"ts": "2026-12-01T10:00:00Z", "status": 200}\n' * 3)


def _run_json(cli: Cli, path: Path, fmt: LogFormat, *options: str) -> AuditReportRead:
    result = cli.invoke("audit", "run", str(path), "--format", fmt.value, "--json", *options)
    assert result.exit_code == 0, result.output
    return AuditReportRead.model_validate_json(result.stdout)


def _list(cli: Cli, *options: str) -> Page[AuditReportSummary]:
    result = cli.invoke("audit", "list", "--json", *options)
    assert result.exit_code == 0, result.output
    return Page[AuditReportSummary].model_validate_json(result.stdout)


# --- run -------------------------------------------------------------------------------------


def test_run_json_persists_a_completed_report_matching_golden(cli: Cli):
    golden = json.loads(NGINX_GOLDEN.read_text(encoding="utf-8"))

    report = _run_json(cli, NGINX_LOG, LogFormat.NGINX_COMBINED)

    assert report.status is AuditStatus.COMPLETED
    assert report.source_name == "nginx_combined.log"
    assert report.summary == golden["summary"]
    assert [f.model_dump(mode="json") for f in report.findings] == golden["findings"]
    assert report.max_severity is Severity.WARNING


def test_run_prints_the_report_and_a_findings_table(cli: Cli):
    result = cli.invoke("audit", "run", str(NGINX_LOG), "--format", "nginx_combined")

    assert result.exit_code == 0, result.output
    out = _plain(result.stdout)
    assert "nginx_combined.log" in out
    assert "completed" in out
    assert "Findings" in out
    for rule_id in ("AUD001", "AUD003", "AUD004", "AUD007"):
        assert rule_id in out
    assert "High 5xx rate" in out


def test_run_without_findings_says_so(cli: Cli):
    result = cli.invoke("audit", "run", str(_clean_jsonl(cli)), "--format", "jsonl")

    assert result.exit_code == 0, result.output
    assert "Findings: none." in _plain(result.stdout)


def test_rejected_run_exits_7_and_keeps_a_failed_report(cli: Cli):
    bad = cli.write("bad.jsonl", b"not json\n" * 5)

    result = cli.invoke("audit", "run", str(bad), "--format", "jsonl")

    assert result.exit_code == 7
    assert "(audit_rejected)" in _plain(result.stderr)
    [stored] = _list(cli).items
    assert str(stored.id) in _plain(result.stderr)
    assert stored.status is AuditStatus.FAILED
    assert stored.error_message is not None


def test_run_attaches_the_report_to_a_named_monitor(cli: Cli):
    added = cli.invoke("monitor", "add", "edge", "https://edge.example.test/", "--json")
    assert added.exit_code == 0, added.output
    monitor = MonitorRead.model_validate_json(added.stdout)

    report = _run_json(cli, _clean_jsonl(cli), LogFormat.JSONL, "--monitor", "edge")

    assert report.monitor_id == monitor.id


def test_run_with_an_unknown_monitor_exits_3_and_stores_nothing(cli: Cli):
    result = cli.invoke(
        "audit", "run", str(_clean_jsonl(cli)), "--format", "jsonl", "--monitor", "nope"
    )

    assert result.exit_code == 3
    assert "(monitor_not_found)" in _plain(result.stderr)
    assert _list(cli).total == 0


def test_run_past_the_size_cap_exits_5(cli: Cli, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PULSEOPS_AUDIT_MAX_UPLOAD_BYTES", "100")
    get_settings.cache_clear()  # the fixture's `db upgrade` cached the old settings

    result = cli.invoke("audit", "run", str(NGINX_LOG), "--format", "nginx_combined")

    assert result.exit_code == 5
    assert "(payload_too_large)" in _plain(result.stderr)
    [stored] = _list(cli).items
    assert stored.status is AuditStatus.FAILED


@pytest.mark.parametrize(
    "args",
    [
        pytest.param(("missing.log", "--format", "jsonl"), id="missing-file"),
        pytest.param((".", "--format", "jsonl"), id="directory"),
        pytest.param(("{log}",), id="no-format"),
        pytest.param(("{log}", "--format", "syslog"), id="unknown-format"),
    ],
)
def test_run_usage_errors_exit_2(cli: Cli, args: tuple[str, ...]):
    log = str(_clean_jsonl(cli))

    result = cli.invoke("audit", "run", *(arg.replace("{log}", log) for arg in args))

    assert result.exit_code == 2


# --- list ------------------------------------------------------------------------------------


def test_list_min_severity_warning_hides_quieter_reports(cli: Cli):
    warning = _run_json(cli, NGINX_LOG, LogFormat.NGINX_COMBINED)
    quiet = _run_json(cli, _clean_jsonl(cli), LogFormat.JSONL)

    assert {item.id for item in _list(cli).items} == {warning.id, quiet.id}
    filtered = _list(cli, "--min-severity", "warning")
    assert [item.id for item in filtered.items] == [warning.id]
    assert filtered.total == 1


def test_list_renders_a_table(cli: Cli):
    report = _run_json(cli, NGINX_LOG, LogFormat.NGINX_COMBINED)

    result = cli.invoke("audit", "list")

    assert result.exit_code == 0, result.output
    out = _plain(result.stdout)
    assert str(report.id) in out
    assert "nginx_combined.log" in out
    assert "Showing 1-1 of 1 audit reports." in out


def test_list_rejects_an_unknown_severity(cli: Cli):
    assert cli.invoke("audit", "list", "--min-severity", "urgent").exit_code == 2


# --- show ------------------------------------------------------------------------------------


def test_show_prints_json_and_table(cli: Cli):
    report = _run_json(cli, NGINX_LOG, LogFormat.NGINX_COMBINED)

    as_json = cli.invoke("audit", "show", str(report.id), "--json")
    as_table = cli.invoke("audit", "show", str(report.id))

    assert as_json.exit_code == 0, as_json.output
    assert AuditReportRead.model_validate_json(as_json.stdout) == report
    assert as_table.exit_code == 0, as_table.output
    out = _plain(as_table.stdout)
    assert str(report.id) in out
    assert report.source_sha256 in out
    assert "AUD004" in out


def test_show_failed_report_includes_its_error(cli: Cli):
    cli.invoke("audit", "run", str(cli.write("bad.jsonl", b"x\n" * 5)), "--format", "jsonl")
    [stored] = _list(cli).items

    result = cli.invoke("audit", "show", str(stored.id))

    assert result.exit_code == 0, result.output
    assert "lines failed to parse" in _plain(result.stdout)


def test_show_unknown_report_exits_3(cli: Cli):
    result = cli.invoke("audit", "show", str(uuid.uuid4()))

    assert result.exit_code == 3
    assert "(audit_report_not_found)" in _plain(result.stderr)


# --- watch (§12.5) ---------------------------------------------------------------------------

JSONL_200 = b'{"ts": "2026-12-01T10:00:00Z", "status": 200}\n'
JSONL_500 = b'{"ts": "2026-12-01T10:00:01Z", "status": 500}\n'


def _append(path: Path, data: bytes) -> None:
    with path.open("ab") as handle:
        handle.write(data)


def _stop_after_writes(
    monkeypatch: pytest.MonkeyPatch,
    path: Path,
    *writes: bytes,
    signum: signal.Signals = signal.SIGINT,
) -> list[float]:
    """Swap the watch sleep for one that appends each write, then sends ``signum`` to itself.

    The signal goes through the command's real handler, so this tests the clean shutdown
    path, and no test waits for wall-clock time.
    """
    slept: list[float] = []
    pending = list(writes)

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)
        if pending:
            _append(path, pending.pop(0))
        else:
            signal.raise_signal(signum)
        await asyncio.sleep(0)  # a yield, not a delay: lets the stop request run

    monkeypatch.setattr(audit_command, "watch_sleep", fake_sleep)
    return slept


def test_watch_audits_lines_appended_after_start_and_exits_0_on_sigint(
    cli: Cli, monkeypatch: pytest.MonkeyPatch
):
    log = cli.write("app.jsonl", JSONL_200 * 4)  # existing lines are not audited
    slept = _stop_after_writes(monkeypatch, log, JSONL_200 + JSONL_500, JSONL_200)
    before = signal.getsignal(signal.SIGINT)

    result = cli.invoke("audit", "watch", str(log), "--format", "jsonl", "--interval", "2")

    assert result.exit_code == 0, result.output
    assert slept == [2, 2, 2]
    assert "Watching app.jsonl (jsonl) from the end, every 2 s." in _plain(result.stderr)
    assert len(result.stdout.strip().splitlines()) == 2
    assert "1 parsed, 0 rejected of 1" in _plain(result.stdout)
    reports = _list(cli).items
    assert sorted(report.lines_total for report in reports) == [1, 2]
    assert {report.status for report in reports} == {AuditStatus.COMPLETED}
    assert signal.getsignal(signal.SIGINT) is before


def test_watch_exits_0_on_sigterm(cli: Cli, monkeypatch: pytest.MonkeyPatch):
    log = cli.write("app.jsonl", b"")
    _stop_after_writes(monkeypatch, log, JSONL_200, signum=signal.SIGTERM)

    result = cli.invoke("audit", "watch", str(log), "--format", "jsonl")

    assert result.exit_code == 0, result.output
    assert [report.lines_total for report in _list(cli).items] == [1]


def test_watch_from_beginning_audits_the_existing_content(
    cli: Cli, monkeypatch: pytest.MonkeyPatch
):
    log = cli.write("access.log", NGINX_LOG.read_bytes())
    _stop_after_writes(monkeypatch, log)

    result = cli.invoke(
        "audit", "watch", str(log), "--format", "nginx_combined", "--from-beginning", "--json"
    )

    assert result.exit_code == 0, result.output
    assert "from the beginning" in _plain(result.stderr)
    [line] = result.stdout.strip().splitlines()
    report = AuditReportRead.model_validate_json(line)
    golden = json.loads(NGINX_GOLDEN.read_text(encoding="utf-8"))
    assert report.log_format is LogFormat.NGINX_COMBINED
    assert report.summary == golden["summary"]
    assert [finding.model_dump(mode="json") for finding in report.findings] == golden["findings"]


def test_watch_json_prints_one_report_per_line(cli: Cli, monkeypatch: pytest.MonkeyPatch):
    log = cli.write("app.jsonl", b"")
    _stop_after_writes(monkeypatch, log, JSONL_200, JSONL_500 * 2)

    result = cli.invoke("audit", "watch", str(log), "--format", "jsonl", "--json")

    assert result.exit_code == 0, result.output
    reports = [AuditReportRead.model_validate_json(line) for line in result.stdout.splitlines()]
    assert [report.lines_total for report in reports] == [1, 2]
    assert reports[1].summary["status_codes"] == {"500": 2}


def test_watch_attaches_reports_to_a_named_monitor(cli: Cli, monkeypatch: pytest.MonkeyPatch):
    added = cli.invoke("monitor", "add", "edge", "https://edge.example.test/", "--json")
    assert added.exit_code == 0, added.output
    monitor = MonitorRead.model_validate_json(added.stdout)
    log = cli.write("app.jsonl", b"")
    _stop_after_writes(monkeypatch, log, JSONL_200)

    result = cli.invoke("audit", "watch", str(log), "--format", "jsonl", "--monitor", "edge")

    assert result.exit_code == 0, result.output
    [report] = _list(cli).items
    assert report.monitor_id == monitor.id


def test_watch_alerts_the_webhook_for_a_warning_batch(cli: Cli, monkeypatch: pytest.MonkeyPatch):
    webhook_url = "https://hooks.example.test/cli/secret-token"
    monkeypatch.setenv("PULSEOPS_ALERT_WEBHOOK_URL", webhook_url)
    get_settings.cache_clear()  # the fixture's `db upgrade` cached the old settings
    added = cli.invoke("monitor", "add", "edge", "https://edge.example.test/", "--json")
    assert added.exit_code == 0, added.output
    log = cli.write("access.log", NGINX_LOG.read_bytes())  # AUD004 fires: a warning
    _stop_after_writes(monkeypatch, log, JSONL_200)  # an unparseable nginx line: rejected batch

    with respx.mock(assert_all_mocked=True) as router:
        webhook = router.post(webhook_url).mock(return_value=httpx.Response(204))
        result = cli.invoke(
            "audit",
            "watch",
            str(log),
            "--format",
            "nginx_combined",
            "--from-beginning",
            "--monitor",
            "edge",
        )

    assert result.exit_code == 0, result.output
    assert webhook.call_count == 1
    payload = json.loads(webhook.calls.last.request.content)
    assert payload["event"] == "audit.findings"
    assert payload["severity"] == "warning"
    assert payload["monitor"]["name"] == "edge"
    assert payload["audit_report"]["source_name"] == "access.log"
    assert "secret-token" not in result.output


def test_watch_keeps_going_after_a_rejected_batch(cli: Cli, monkeypatch: pytest.MonkeyPatch):
    log = cli.write("app.jsonl", b"")
    _stop_after_writes(monkeypatch, log, b"garbage\n" * 3, JSONL_200)

    result = cli.invoke("audit", "watch", str(log), "--format", "jsonl")

    assert result.exit_code == 0, result.output
    statuses = sorted(report.status for report in _list(cli).items)
    assert statuses == [AuditStatus.COMPLETED, AuditStatus.FAILED]


def test_watch_with_an_unknown_monitor_exits_3(cli: Cli, monkeypatch: pytest.MonkeyPatch):
    log = cli.write("app.jsonl", b"")
    _stop_after_writes(monkeypatch, log)

    result = cli.invoke("audit", "watch", str(log), "--format", "jsonl", "--monitor", "nope")

    assert result.exit_code == 3
    assert "(monitor_not_found)" in _plain(result.stderr)
    assert _list(cli).total == 0


@pytest.mark.parametrize(
    "args",
    [
        pytest.param(("missing.log", "--format", "jsonl"), id="missing-file"),
        pytest.param((".", "--format", "jsonl"), id="directory"),
        pytest.param(("{log}",), id="no-format"),
        pytest.param(("{log}", "--format", "syslog"), id="unknown-format"),
        pytest.param(("{log}", "--format", "jsonl", "--interval", "0"), id="interval-zero"),
        pytest.param(("{log}", "--format", "jsonl", "--interval", "3601"), id="interval-high"),
        pytest.param(("{log}", "--format", "jsonl", "--interval", "soon"), id="interval-text"),
    ],
)
def test_watch_usage_errors_exit_2(cli: Cli, args: tuple[str, ...]):
    log = str(_clean_jsonl(cli))

    result = cli.invoke("audit", "watch", *(arg.replace("{log}", log) for arg in args))

    assert result.exit_code == 2
