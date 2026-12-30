"""Monitor configuration management: CRUD, pause and resume (ARCHITECTURE §10, §11).

``MonitorService`` writes **configuration columns only**. The runtime-state columns (``status``,
the streak counters, ``last_probe_at``, ``last_status_change_at``, ``tls_expires_at``,
``tls_alert_level``) belong to the probe pipeline (invariant I7, §6.4).
"""

import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy.exc import InterfaceError, OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pulseops.core.clock import Clock
from pulseops.core.errors import DatabaseUnavailableError, DomainValidationError, NotFoundError
from pulseops.core.logging import log_event
from pulseops.db.models import Monitor
from pulseops.domain.enums import MonitorStatus
from pulseops.domain.freshness import is_overdue
from pulseops.repositories.monitors import MonitorRepository, name_taken
from pulseops.schemas.common import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, Page
from pulseops.schemas.monitors import (
    MonitorCreate,
    MonitorRead,
    MonitorUpdate,
    cross_field_errors,
)

logger = logging.getLogger(__name__)


def _not_found(reference: uuid.UUID | str) -> NotFoundError:
    """The ``monitor_not_found`` error for an id or a name."""
    label = f"{reference!r}" if isinstance(reference, str) else str(reference)
    return NotFoundError("monitor", f"Monitor {label} not found.")


def monitor_read(monitor: Monitor, now: datetime) -> MonitorRead:
    """``monitor`` as a response, with ``overdue`` decided at ``now``, the server's time (§8.7)."""
    overdue = is_overdue(
        enabled=monitor.enabled,
        updated_at=monitor.updated_at,
        interval_seconds=monitor.interval_seconds,
        timeout_seconds=monitor.timeout_seconds,
        now=now,
    )
    return MonitorRead.model_validate(monitor).model_copy(update={"overdue": overdue})


@dataclass(frozen=True, slots=True)
class MonitorSchedule:
    """What the scheduler needs to know about an enabled monitor."""

    monitor_id: uuid.UUID
    interval_seconds: int


class MonitorService:
    """Create, read, update, delete, pause and resume monitors. One unit of work per call."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], clock: Clock) -> None:
        self._session_factory = session_factory
        self._clock = clock

    @asynccontextmanager
    async def _unit_of_work(self) -> AsyncIterator[MonitorRepository]:
        """Open a session and transaction; map driver connectivity errors (§9.3)."""
        try:
            async with self._session_factory() as session, session.begin():
                yield MonitorRepository(session)
        except (OperationalError, InterfaceError) as exc:
            # `exc.orig` is the driver's message, without the SQL statement or the URL.
            raise DatabaseUnavailableError(f"Database unavailable: {exc.orig}") from exc

    @staticmethod
    async def _require(repository: MonitorRepository, monitor_id: uuid.UUID) -> Monitor:
        monitor = await repository.get(monitor_id)
        if monitor is None:
            raise _not_found(monitor_id)
        return monitor

    def _read(self, monitor: Monitor) -> MonitorRead:
        """``monitor`` as a response, judged by the service's clock."""
        return monitor_read(monitor, self._clock.now())

    async def create(self, data: MonitorCreate) -> MonitorRead:
        """Create a monitor; a taken name raises ``ConflictError(monitor_name_taken)``."""
        async with self._unit_of_work() as repository:
            if await repository.get_by_name(data.name) is not None:
                raise name_taken(data.name)
            now = self._clock.now()
            monitor = await repository.add(
                Monitor(**data.model_dump(), created_at=now, updated_at=now)
            )
            result = self._read(monitor)
        log_event(logger, "monitor.created", monitor_id=str(result.id), name=result.name)
        return result

    async def get(self, monitor_id: uuid.UUID) -> MonitorRead:
        """Return the monitor with ``monitor_id`` or raise ``NotFoundError``."""
        async with self._unit_of_work() as repository:
            return self._read(await self._require(repository, monitor_id))

    async def get_by_name(self, name: str) -> MonitorRead:
        """Return the monitor called ``name`` or raise ``NotFoundError``."""
        async with self._unit_of_work() as repository:
            monitor = await repository.get_by_name(name)
            if monitor is None:
                raise _not_found(name)
            return self._read(monitor)

    async def list(
        self,
        *,
        enabled: bool | None = None,
        status: MonitorStatus | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
        offset: int = 0,
    ) -> Page[MonitorRead]:
        """Return one page of monitors ordered by name (§10 pagination)."""
        if not 1 <= limit <= MAX_PAGE_LIMIT:
            raise DomainValidationError(f"limit must be between 1 and {MAX_PAGE_LIMIT}.")
        if offset < 0:
            raise DomainValidationError("offset must be zero or greater.")
        async with self._unit_of_work() as repository:
            monitors, total = await repository.list(
                enabled=enabled, status=status, limit=limit, offset=offset
            )
            items = [self._read(monitor) for monitor in monitors]
        return Page[MonitorRead](items=items, total=total, limit=limit, offset=offset)

    async def enabled_schedules(self) -> tuple[MonitorSchedule, ...]:
        """Return the id and interval of every enabled monitor, ordered by id (§8.4)."""
        async with self._unit_of_work() as repository:
            rows = await repository.enabled_schedules()
        return tuple(MonitorSchedule(monitor_id, interval) for monitor_id, interval in rows)

    async def update(self, monitor_id: uuid.UUID, data: MonitorUpdate) -> MonitorRead:
        """Apply a partial update, re-validating cross-field rules on the merged state."""
        changes = data.changes()
        if not changes:
            raise DomainValidationError("An update must change at least one field.")
        async with self._unit_of_work() as repository:
            monitor = await self._require(repository, monitor_id)
            errors = cross_field_errors(
                method=changes.get("method", monitor.method),
                keyword=changes.get("keyword", monitor.keyword),
                interval_seconds=changes.get("interval_seconds", monitor.interval_seconds),
                timeout_seconds=changes.get("timeout_seconds", monitor.timeout_seconds),
            )
            if errors:
                raise DomainValidationError(f"Invalid monitor configuration: {'; '.join(errors)}.")
            new_name = changes.get("name", monitor.name)
            if new_name != monitor.name and await repository.get_by_name(new_name) is not None:
                raise name_taken(new_name)
            for field, value in changes.items():
                setattr(monitor, field, value)
            monitor.updated_at = self._clock.now()
            await repository.flush(new_name)
            result = self._read(monitor)
        log_event(logger, "monitor.updated", monitor_id=str(monitor_id), fields=sorted(changes))
        return result

    async def delete(self, monitor_id: uuid.UUID) -> None:
        """Delete a monitor together with its probe runs and incidents."""
        async with self._unit_of_work() as repository:
            await repository.delete(await self._require(repository, monitor_id))
        log_event(logger, "monitor.deleted", monitor_id=str(monitor_id))

    async def pause(self, monitor_id: uuid.UUID) -> MonitorRead:
        """Set ``enabled=False``. Idempotent: an already paused monitor is not written."""
        return await self._set_enabled(monitor_id, enabled=False)

    async def resume(self, monitor_id: uuid.UUID) -> MonitorRead:
        """Set ``enabled=True``. Idempotent: an already enabled monitor is not written."""
        return await self._set_enabled(monitor_id, enabled=True)

    async def _set_enabled(self, monitor_id: uuid.UUID, *, enabled: bool) -> MonitorRead:
        async with self._unit_of_work() as repository:
            monitor = await self._require(repository, monitor_id)
            changed = monitor.enabled is not enabled
            if changed:
                monitor.enabled = enabled
                monitor.updated_at = self._clock.now()
            result = self._read(monitor)
        if changed:
            event = "monitor.resumed" if enabled else "monitor.paused"
            log_event(logger, event, monitor_id=str(monitor_id))
        return result
