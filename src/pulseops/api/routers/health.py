"""Liveness and readiness probes, always unauthenticated (ARCHITECTURE §10 rows 1-2, §9.3)."""

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from pulseops.api.deps import EngineDep, WorkerHeartbeatServiceDep
from pulseops.api.errors import problem_response
from pulseops.domain.enums import WorkerState
from pulseops.services.health import check_readiness

router = APIRouter(tags=["health"])

SERVICE_UNAVAILABLE = 503


class HealthRead(BaseModel):
    """``/healthz`` body."""

    status: Literal["ok"] = "ok"


class ReadinessRead(BaseModel):
    """``/readyz`` body when the database is reachable and migrated to head.

    ``worker`` is informative: a stale or missing worker still answers 200 (§8.7).
    """

    status: Literal["ready"] = "ready"
    revision: str | None
    worker: WorkerState
    worker_last_seen_at: datetime | None
    generated_at: datetime


@router.get("/healthz")
async def healthz() -> HealthRead:
    """Liveness: the process is serving requests."""
    return HealthRead()


@router.get(
    "/readyz",
    response_model=ReadinessRead,
    responses={SERVICE_UNAVAILABLE: {"description": "Database unavailable or migrations pending"}},
)
async def readyz(
    request: Request, engine: EngineDep, heartbeat: WorkerHeartbeatServiceDep
) -> ReadinessRead | JSONResponse:
    """Readiness: the database answers and its schema is at head. Never raises (§9.3).

    Also reports whether the worker is alive, which never changes the status code (§8.7).
    """
    readiness = await check_readiness(engine, heartbeat)
    if readiness.problem is not None:
        return problem_response(
            request,
            status=SERVICE_UNAVAILABLE,
            code=readiness.problem.code,
            detail=readiness.problem.detail,
        )
    return ReadinessRead(
        revision=readiness.revision,
        worker=readiness.worker.state,
        worker_last_seen_at=readiness.worker.last_seen_at,
        generated_at=readiness.worker.checked_at,
    )
