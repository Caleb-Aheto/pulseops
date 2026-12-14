"""Incident routes: list, get and acknowledge (ARCHITECTURE §10 rows 13-15, §8).

Routes only translate HTTP to ``IncidentService`` calls: no ``try/except`` (§9.3).
"""

import uuid
from typing import Annotated

from fastapi import APIRouter, Query

from pulseops.api.deps import IncidentServiceDep
from pulseops.domain.enums import IncidentStatus
from pulseops.schemas.common import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, Page
from pulseops.schemas.incidents import IncidentRead

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.get("")
async def list_incidents(
    service: IncidentServiceDep,
    status: Annotated[IncidentStatus | None, Query(description="Only this status.")] = None,
    monitor_id: Annotated[uuid.UUID | None, Query(description="Only this monitor's.")] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_LIMIT)] = DEFAULT_PAGE_LIMIT,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> Page[IncidentRead]:
    """List incidents: open first, then ``opened_at`` newest first (row 13)."""
    return await service.list(status=status, monitor_id=monitor_id, limit=limit, offset=offset)


@router.get("/{incident_id}")
async def get_incident(incident_id: uuid.UUID, service: IncidentServiceDep) -> IncidentRead:
    """Get one incident (row 14)."""
    return await service.get(incident_id)


@router.post("/{incident_id}/acknowledge")
async def acknowledge_incident(incident_id: uuid.UUID, service: IncidentServiceDep) -> IncidentRead:
    """Set ``acknowledged_at``; idempotent while open, 409 ``incident_resolved`` after (row 15)."""
    return await service.acknowledge(incident_id)
