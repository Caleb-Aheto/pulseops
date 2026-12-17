"""Alert routes: the webhook delivery history and the test alert (ARCHITECTURE §10 rows 20-21).

Routes only translate HTTP to ``AlertDeliveryService`` calls: no ``try/except`` (§9.3).
"""

from typing import Annotated

from fastapi import APIRouter, Query

from pulseops.api.deps import AlertDeliveryServiceDep
from pulseops.domain.enums import AlertDeliveryStatus
from pulseops.schemas.alerts import AlertDeliveryRead
from pulseops.schemas.common import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, Page

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("/deliveries")
async def list_alert_deliveries(
    service: AlertDeliveryServiceDep,
    status: Annotated[AlertDeliveryStatus | None, Query(description="Only this outcome.")] = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE_LIMIT)] = DEFAULT_PAGE_LIMIT,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> Page[AlertDeliveryRead]:
    """List webhook deliveries, newest first (row 20)."""
    return await service.list(status=status, limit=limit, offset=offset)


@router.post("/test", status_code=201)
async def send_test_alert(service: AlertDeliveryServiceDep) -> AlertDeliveryRead:
    """Send a harmless ``alert.test`` through the delivery and retry pipeline (row 21).

    Returns the recorded delivery, ``delivered`` or ``failed``. ``409 webhook_not_configured``
    when ``PULSEOPS_ALERT_WEBHOOK_URL`` is empty.
    """
    return await service.send_test()
