"""Audit upload and report models (ARCHITECTURE §10 rows 16-18)."""

import uuid

import pytest
from pydantic import ValidationError
from tests.conftest import FROZEN_START

from pulseops.db.models import AuditReport
from pulseops.domain.enums import AuditStatus, LogFormat, Severity
from pulseops.schemas.audits import (
    AuditReportRead,
    AuditReportSummary,
    AuditUploadForm,
    FindingRead,
)

FINDING = {
    "rule_id": "AUD004",
    "severity": "warning",
    "title": "Sensitive path scan",
    "detail": "5 request(s) targeted sensitive paths.",
    "evidence": {"paths": [{"path": "/.env", "count": 2}]},
}


def _orm_report() -> AuditReport:
    return AuditReport(
        id=uuid.uuid4(),
        monitor_id=None,
        source_name="access.log",
        source_sha256="a" * 64,
        source_bytes=123,
        log_format=LogFormat.NGINX_COMBINED,
        status=AuditStatus.COMPLETED,
        max_severity=Severity.WARNING,
        lines_total=10,
        lines_parsed=9,
        lines_rejected=1,
        window_start=FROZEN_START,
        window_end=FROZEN_START,
        summary={"requests": 9},
        findings=[FINDING],
        error_message=None,
        created_at=FROZEN_START,
        completed_at=FROZEN_START,
    )


def test_read_validates_stored_findings_into_finding_models():
    report = AuditReportRead.model_validate(_orm_report())

    assert report.findings == [FindingRead.model_validate(FINDING)]
    assert report.findings[0].severity is Severity.WARNING
    assert report.model_dump(mode="json")["findings"] == [FINDING]
    assert report.summary == {"requests": 9}


def test_summary_omits_findings_and_aggregates():
    fields = AuditReportSummary.model_validate(_orm_report()).model_dump()

    assert "findings" not in fields
    assert "summary" not in fields
    assert fields["max_severity"] is Severity.WARNING


def test_finding_rejects_an_unknown_severity():
    with pytest.raises(ValidationError):
        FindingRead.model_validate(FINDING | {"severity": "urgent"})


# --- AuditUploadForm (§10 row 16) -----------------------------------------------------------


def test_upload_form_parses_the_format_and_an_optional_monitor():
    monitor_id = uuid.uuid4()

    with_monitor = AuditUploadForm.model_validate(
        {"log_format": "nginx_combined", "monitor_id": str(monitor_id)}
    )
    without = AuditUploadForm.model_validate({"log_format": "jsonl"})

    assert (with_monitor.log_format, with_monitor.monitor_id) == (
        LogFormat.NGINX_COMBINED,
        monitor_id,
    )
    assert without.monitor_id is None


@pytest.mark.parametrize(
    "fields",
    [{}, {"log_format": "syslog"}, {"log_format": "jsonl", "extra": "x"}],
)
def test_upload_form_rejects_missing_unknown_or_extra_fields(fields: dict[str, str]):
    with pytest.raises(ValidationError):
        AuditUploadForm.model_validate(fields)
