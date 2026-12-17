"""Anonymous status data, ``GET /api/v1/public/status`` (ARCHITECTURE §10 row 23, §10.3, ADR-14).

The one ``/api/v1`` route without bearer auth: the app mounts this router without
``require_token``, behind ``require_public_status`` instead. Routes only translate HTTP to
``PublicStatusService`` calls: no ``try/except`` (§9.3).
"""

from typing import Final

from fastapi import APIRouter, Response

from pulseops.api.deps import PublicStatusServiceDep
from pulseops.schemas.public_status import PublicStatusRead

router = APIRouter(prefix="/public", tags=["status"])

# Long enough for a reverse proxy to absorb bursts, short beside the page's 30 s refresh. No
# `public`: a shared cache must not reuse it for a request carrying credentials.
CACHE_CONTROL: Final = "max-age=15"


@router.get(
    "/status",
    responses={404: {"description": "The public status page is disabled."}},
)
async def public_status(service: PublicStatusServiceDep, response: Response) -> PublicStatusRead:
    """Overall state, enabled monitors and open incidents, with no internal detail (row 23)."""
    response.headers["Cache-Control"] = CACHE_CONTROL
    return await service.snapshot()
