"""Monitor routes: configuration, manual probes and telemetry (ARCHITECTURE §10 rows 3-12).

Routes only translate HTTP to service calls: no ``try/except`` (§9.3). Domain errors reach the
problem+json handlers in ``api/errors.py``.
"""

import uuid
from typing import Annotated

from fastapi import APIRouter, Query, Request, Response
from pydantic import AwareDatetime

from pulseops.api.deps import MonitorServiceDep, ProbeServiceDep, UptimeServiceDep
from pulseops.domain.enums import MonitorStatus, ProbeOutcome, ProbeTrigger, UptimeWindow
from pulseops.schemas.common import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, Page
from pulseops.schemas.monitors import MonitorCreate, MonitorRead, MonitorUpdate
from pulseops.schemas.probes import ProbeRunRead, UptimeRead

router = APIRouter(prefix="/monitors", tags=["monitors"])

GET_MONITOR_ROUTE = "get_monitor"


@router.get("")
async def list_monitors(
    service: MonitorServiceDep,
    enabled: Annotated[bool | None, Query(description="Only enabled or paused monitors.")] = None,
    status: Annotated[MonitorStatus | None, Query(description="Only this status.")] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_LIMIT)] = DEFAULT_PAGE_LIMIT,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> Page[MonitorRead]:
    """List monitors ordered by name (row 3)."""
    return await service.list(enabled=enabled, status=status, limit=limit, offset=offset)


@router.post("", status_code=201)
async def create_monitor(
    data: MonitorCreate, service: MonitorServiceDep, request: Request, response: Response
) -> MonitorRead:
    """Create a monitor; ``Location`` points at the new resource (row 4)."""
    monitor = await service.create(data)
    response.headers["Location"] = str(
        request.app.url_path_for(GET_MONITOR_ROUTE, monitor_id=str(monitor.id))
    )
    return monitor


@router.get("/{monitor_id}", name=GET_MONITOR_ROUTE)
async def get_monitor(monitor_id: uuid.UUID, service: MonitorServiceDep) -> MonitorRead:
    """Get one monitor (row 5)."""
    return await service.get(monitor_id)


@router.patch("/{monitor_id}")
async def update_monitor(
    monitor_id: uuid.UUID, data: MonitorUpdate, service: MonitorServiceDep
) -> MonitorRead:
    """Partially update a monitor's configuration; at least one field (row 6)."""
    return await service.update(monitor_id, data)


@router.delete("/{monitor_id}", status_code=204, response_class=Response)
async def delete_monitor(monitor_id: uuid.UUID, service: MonitorServiceDep) -> Response:
    """Delete a monitor with its probe runs and incidents (row 7)."""
    await service.delete(monitor_id)
    return Response(status_code=204)


@router.post("/{monitor_id}/pause")
async def pause_monitor(monitor_id: uuid.UUID, service: MonitorServiceDep) -> MonitorRead:
    """Set ``enabled=false``; idempotent (row 8)."""
    return await service.pause(monitor_id)


@router.post("/{monitor_id}/resume")
async def resume_monitor(monitor_id: uuid.UUID, service: MonitorServiceDep) -> MonitorRead:
    """Set ``enabled=true``; idempotent (row 9)."""
    return await service.resume(monitor_id)


@router.post("/{monitor_id}/probe", status_code=201)
async def probe_monitor(monitor_id: uuid.UUID, service: ProbeServiceDep) -> ProbeRunRead:
    """Probe now with ``trigger=manual``, paused or not; 429 + ``Retry-After`` in cooldown (row 10).

    Manual runs never move streaks, status or incidents (ADR-5, §8.4).
    """
    return await service.run_manual(monitor_id)


@router.get("/{monitor_id}/probe-runs")
async def list_probe_runs(
    monitor_id: uuid.UUID,
    service: UptimeServiceDep,
    since: Annotated[
        AwareDatetime | None, Query(description="Only runs that started at or after this.")
    ] = None,
    until: Annotated[
        AwareDatetime | None, Query(description="Only runs that started before this.")
    ] = None,
    outcome: Annotated[ProbeOutcome | None, Query(description="Only this outcome.")] = None,
    trigger: Annotated[ProbeTrigger | None, Query(description="Only this trigger.")] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_LIMIT)] = DEFAULT_PAGE_LIMIT,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> Page[ProbeRunRead]:
    """Probe history, newest ``started_at`` first; ``[since, until)`` is half-open (row 11)."""
    return await service.list_runs(
        monitor_id,
        since=since,
        until=until,
        outcome=outcome,
        trigger=trigger,
        limit=limit,
        offset=offset,
    )


@router.get("/{monitor_id}/uptime")
async def get_uptime(
    monitor_id: uuid.UUID,
    service: UptimeServiceDep,
    window: Annotated[UptimeWindow, Query(description="Window ending now.")] = (
        UptimeWindow.ONE_DAY
    ),
) -> UptimeRead:
    """Uptime, latency percentiles and downtime over the window (row 12, §8.5)."""
    return await service.summarize(monitor_id, window)
