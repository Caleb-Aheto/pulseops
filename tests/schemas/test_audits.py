"""Audit report response models (ARCHITECTURE §10 rows 17-18)."""

import uuid

import pytest
from pydantic import ValidationError
from tests.conftest import FROZEN_START

from pulseops.db.models import AuditReport
from pulseops.domain.enums import AuditStatus, LogFormat, Severity
from pulseops.schemas.audits import AuditReportRead, AuditReportSummary, FindingRead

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
