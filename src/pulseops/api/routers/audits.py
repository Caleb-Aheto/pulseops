"""Audit report routes: upload and run, list and get (ARCHITECTURE §10 rows 16-18, §12).

Routes only translate HTTP to ``AuditService`` calls: no ``try/except`` (§9.3). The upload is
streamed and size-capped by ``api/uploads.py`` before the service sees it.
"""

import uuid
from typing import Annotated

from fastapi import APIRouter, Query, Request, Response

from pulseops.api.deps import AuditServiceDep, SettingsDep
from pulseops.api.uploads import UPLOAD_OPENAPI, AuditUploadDep
from pulseops.domain.enums import AuditStatus, Severity
from pulseops.schemas.audits import AuditReportRead, AuditReportSummary
from pulseops.schemas.common import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, Page

router = APIRouter(prefix="/audit-reports", tags=["audits"])

GET_AUDIT_REPORT_ROUTE = "get_audit_report"


@router.post("", status_code=201, openapi_extra=UPLOAD_OPENAPI)
async def upload_audit_report(
    upload: AuditUploadDep,
    service: AuditServiceDep,
    settings: SettingsDep,
    request: Request,
    response: Response,
) -> AuditReportRead:
    """Upload a log file and audit it synchronously; ``Location`` points at the report (row 16).

    413 ``payload_too_large`` past ``AUDIT_MAX_UPLOAD_BYTES``; 422 ``audit_rejected`` (with
    ``report_id``) when too many lines fail to parse; 404 for an unknown ``monitor_id``.
    """
    report = await service.run_audit(
        upload.file,
        upload.filename,
        upload.log_format,
        monitor_id=upload.monitor_id,
        max_bytes=settings.audit_max_upload_bytes,
    )
    response.headers["Location"] = str(
        request.app.url_path_for(GET_AUDIT_REPORT_ROUTE, report_id=str(report.id))
    )
    return report


@router.get("")
async def list_audit_reports(
    service: AuditServiceDep,
    monitor_id: Annotated[uuid.UUID | None, Query(description="Only this monitor's.")] = None,
    min_severity: Annotated[
        Severity | None, Query(description="Only reports whose max severity is at least this.")
    ] = None,
    status: Annotated[AuditStatus | None, Query(description="Only this status.")] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_LIMIT)] = DEFAULT_PAGE_LIMIT,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> Page[AuditReportSummary]:
    """List reports newest first, without ``summary`` or ``findings`` (row 17)."""
    return await service.list(
        monitor_id=monitor_id,
        min_severity=min_severity,
        status=status,
        limit=limit,
        offset=offset,
    )


@router.get("/{report_id}", name=GET_AUDIT_REPORT_ROUTE)
async def get_audit_report(report_id: uuid.UUID, service: AuditServiceDep) -> AuditReportRead:
    """Get a full report with its ``summary`` and ``findings`` (row 18)."""
    return await service.get(report_id)
