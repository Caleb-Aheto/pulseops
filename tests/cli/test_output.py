"""CLI rendering details that the command tests cannot see: severity colours (ARCHITECTURE §11)."""

import io

import pytest
from rich.console import Console

from pulseops.cli import output
from pulseops.domain.enums import Severity
from pulseops.schemas.audits import FindingRead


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
