"""CLI rendering details that the command tests cannot see: severity colours (ARCHITECTURE §11)."""

import io
import re
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from rich.console import Console

from pulseops.cli import output
from pulseops.domain.enums import Severity, UptimeWindow
from pulseops.domain.stats import uptime_pct
from pulseops.schemas.audits import FindingRead
from pulseops.schemas.probes import UptimeRead


def _finding(rule_id: str, severity: Severity) -> FindingRead:
    return FindingRead(
        rule_id=rule_id, severity=severity, title="Title", detail="Detail.", evidence={}
    )


@pytest.fixture
def recorded(monkeypatch: pytest.MonkeyPatch) -> Console:
    """Swap the CLI console for one that always emits ANSI colour into a buffer."""
    console = Console(
        file=io.StringIO(), force_terminal=True, color_system="standard", width=120, record=True
    )
    monkeypatch.setattr(output, "console", console)
    return console


@pytest.mark.parametrize(
    ("severity", "ansi"),
    [
        (Severity.INFO, "\x1b[36m"),  # cyan
        (Severity.WARNING, "\x1b[33m"),  # yellow
        (Severity.CRITICAL, "\x1b[1;31m"),  # bold red
    ],
)
def test_findings_table_colours_each_severity(recorded: Console, severity: Severity, ansi: str):
    output.print_findings([_finding("AUD001", severity)])

    rendered = recorded.file.getvalue()
    assert f"{ansi}{severity.value}" in rendered


def test_findings_title_and_detail_are_not_parsed_as_markup(recorded: Console):
    finding = FindingRead(
        rule_id="AUD004",
        severity=Severity.WARNING,
        title="[bold]Title[/bold]",
        detail="Path [red]/x[/red]",
        evidence={},
    )

    output.print_findings([finding])

    text = recorded.export_text()
    assert "[bold]Title[/bold]" in text
    assert "Path [red]/x[/red]" in text


@pytest.mark.parametrize(("successful", "shown"), [(259_199, "99.999 %"), (259_200, "100.000 %")])
def test_uptime_reads_100_only_when_every_probe_succeeded(
    recorded: Console, successful: int, shown: str
):
    end = datetime(2026, 1, 31, tzinfo=UTC)
    uptime = UptimeRead(
        monitor_id=uuid.uuid4(),
        window=UptimeWindow.THIRTY_DAYS,
        start=end - timedelta(days=30),
        end=end,
        total_probes=259_200,
        successful_probes=successful,
        uptime_pct=uptime_pct(successful, 259_200),
        latency_ms=None,
        incident_count=0,
        downtime_seconds=0,
    )

    output.print_uptime(uptime, title="uptime")

    assert re.search(rf"Uptime\s+[|│]\s+{re.escape(shown)}", recorded.export_text())
