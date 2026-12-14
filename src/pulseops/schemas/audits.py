"""Audit upload and report models (ARCHITECTURE §10 rows 16-18, §12)."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from pulseops.domain.enums import AuditStatus, LogFormat, Severity


class AuditUploadForm(BaseModel):
    """The non-file fields of the multipart audit upload (§10 row 16)."""

    model_config = ConfigDict(extra="forbid")

    log_format: LogFormat
    monitor_id: uuid.UUID | None = None


class FindingRead(BaseModel):
    """One rule hit in the §12.4 finding shape."""

    model_config = ConfigDict(from_attributes=True)

    rule_id: str
    severity: Severity
    title: str
    detail: str
    evidence: dict[str, Any]


class AuditReportSummary(BaseModel):
    """A report without its ``summary`` and ``findings``, as listed (§10 row 17)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    monitor_id: uuid.UUID | None
    source_name: str
    source_sha256: str
    source_bytes: int
    log_format: LogFormat
    status: AuditStatus
    max_severity: Severity
    lines_total: int
    lines_parsed: int
    lines_rejected: int
    window_start: datetime | None
    window_end: datetime | None
    error_message: str | None
    created_at: datetime
    completed_at: datetime | None


class AuditReportRead(AuditReportSummary):
    """A full report: the listed fields plus the aggregates and the findings (§10 row 18)."""

    summary: dict[str, Any]
    findings: list[FindingRead]
