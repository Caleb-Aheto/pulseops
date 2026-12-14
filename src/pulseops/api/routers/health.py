"""Liveness and readiness probes, always unauthenticated (ARCHITECTURE §10 rows 1-2, §9.3)."""

from typing import Literal

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from pulseops.api.deps import EngineDep
from pulseops.api.errors import problem_response
from pulseops.services.health import check_readiness

router = APIRouter(tags=["health"])

SERVICE_UNAVAILABLE = 503


class HealthRead(BaseModel):
    """``/healthz`` body."""

    status: Literal["ok"] = "ok"


class ReadinessRead(BaseModel):
    """``/readyz`` body when the database is reachable and migrated to head."""

    status: Literal["ready"] = "ready"
    revision: str | None


@router.get("/healthz")
async def healthz() -> HealthRead:
    """Liveness: the process is serving requests."""
    return HealthRead()


@router.get(
    "/readyz",
    response_model=ReadinessRead,
    responses={SERVICE_UNAVAILABLE: {"description": "Database unavailable or migrations pending"}},
)
async def readyz(request: Request, engine: EngineDep) -> ReadinessRead | JSONResponse:
    """Readiness: the database answers and its schema is at head. Never raises (§9.3)."""
    readiness = await check_readiness(engine)
    if readiness.problem is not None:
        return problem_response(
            request,
            status=SERVICE_UNAVAILABLE,
            code=readiness.problem.code,
            detail=readiness.problem.detail,
        )
    return ReadinessRead(revision=readiness.revision)
