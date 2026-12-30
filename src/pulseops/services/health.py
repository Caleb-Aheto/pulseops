"""Readiness: the database is reachable and its schema is at the head revision (ARCHITECTURE §9.3).

A ready answer also carries the worker's liveness (§8.7). It never affects readiness itself: the
API can serve without a worker, and Compose starts the worker only once the API is ready (§3).

The API's ``/readyz`` route reads this service, because ``api`` may not import ``db.migrate``
(§4). The check never raises a domain error: every failure becomes a ``Readiness`` value.
"""

import asyncio
from dataclasses import dataclass
from typing import Final

from sqlalchemy.ext.asyncio import AsyncEngine

from pulseops.core.errors import DatabaseUnavailableError
from pulseops.db import migrate
from pulseops.services.worker_heartbeat import WorkerHeartbeatService, WorkerLiveness

DATABASE_UNAVAILABLE: Final = "database_unavailable"
MIGRATIONS_PENDING: Final = "migrations_pending"


@dataclass(frozen=True, slots=True)
class NotReady:
    """Why the service is not ready: a stable ``code`` and a human ``detail``."""

    code: str
    detail: str


@dataclass(frozen=True, slots=True)
class Readiness:
    """The outcome of a readiness check; ``problem`` is ``None`` when ready.

    ``worker`` is read only when ready: before the migrations its table may not exist.
    """

    revision: str | None
    problem: NotReady | None = None
    worker: WorkerLiveness | None = None

    @property
    def ready(self) -> bool:
        """Whether the database is reachable and at the head revision."""
        return self.problem is None


async def check_readiness(engine: AsyncEngine, heartbeat: WorkerHeartbeatService) -> Readiness:
    """Report whether the database answers and is migrated to head (``is_at_head`` semantics).

    One query reads the current revision; comparing it with the packaged head is exactly
    :func:`pulseops.db.migrate.is_at_head`, without a second round trip for the revision.
    """
    try:
        current = await migrate.current_revision(engine)
    except DatabaseUnavailableError as exc:
        return Readiness(revision=None, problem=NotReady(DATABASE_UNAVAILABLE, exc.detail))
    head = await asyncio.to_thread(migrate.head_revision)
    if current != head:
        detail = f"Database is at revision {current or 'base'}; expected {head}."
        return Readiness(revision=current, problem=NotReady(MIGRATIONS_PENDING, detail))
    try:
        worker = await heartbeat.liveness()
    except DatabaseUnavailableError as exc:
        return Readiness(revision=current, problem=NotReady(DATABASE_UNAVAILABLE, exc.detail))
    return Readiness(revision=current, worker=worker)
