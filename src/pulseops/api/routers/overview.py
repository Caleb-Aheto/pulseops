"""The overview route: every monitor with its telemetry (ARCHITECTURE §10 row 24, ADR-17).

It only translates HTTP to ``OverviewService``: no ``try/except`` (§9.3).
"""

from typing import Annotated

from fastapi import APIRouter, Query

from pulseops.api.deps import OverviewServiceDep
from pulseops.domain.enums import UptimeWindow
from pulseops.schemas.common import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT
from pulseops.schemas.overview import OverviewRead

router = APIRouter(prefix="/overview", tags=["overview"])


@router.get("")
async def read_overview(
    service: OverviewServiceDep,
    window: Annotated[
        UptimeWindow, Query(description="Period ending now, for uptime and latency.")
    ] = UptimeWindow.ONE_DAY,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_LIMIT)] = DEFAULT_PAGE_LIMIT,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> OverviewRead:
    """List monitors by name with uptime, latency and their latest 30 checks (row 24)."""
    return await service.read(window, limit=limit, offset=offset)
