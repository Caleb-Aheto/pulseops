"""Incident lifecycle: apply state-machine decisions, list, get and acknowledge (ARCHITECTURE §8).

``load`` and ``apply`` run inside the probe pipeline's transaction (``ProbeService``), so the
probe run, the incident change and the monitor's new status commit together (I3, §6.4). They
never write the monitor's runtime-state columns (I7). The other methods are one unit of work
each.
"""

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pulseops.core.clock import Clock
from pulseops.core.errors import ConflictError, DomainValidationError, NotFoundError
from pulseops.core.logging import log_event
from pulseops.db.models import Incident, Monitor, ProbeRun
from pulseops.domain.enums import IncidentStatus
from pulseops.domain.incident_policy import Action, Decision, MonitorState, evaluate
from pulseops.repositories.incidents import IncidentRepository, is_open_incident_conflict
from pulseops.schemas.common import DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT, Page
from pulseops.schemas.incidents import IncidentRead
from pulseops.services.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)

# §14 event name for each action that changes an incident.
_ACTION_EVENTS: Final[dict[Action, str]] = {
    Action.OPEN: "incident.opened",
    Action.REOPEN: "incident.reopened",
    Action.EXTEND: "incident.extended",
    Action.RESOLVE: "incident.resolved",
}


@dataclass(frozen=True, slots=True)
class IncidentContext:
    """What the state machine sees for one monitor, with the incidents it may act on."""

    state: MonitorState
    open_incident: Incident | None
    last_resolved: Incident | None


@dataclass(frozen=True, slots=True)
class AppliedDecision:
    """The decision that was applied and the incident it touched (``None`` for ``NONE``)."""

    decision: Decision
    incident_id: uuid.UUID | None


def _not_found(incident_id: uuid.UUID) -> NotFoundError:
    return NotFoundError("incident", f"Incident {incident_id} not found.")


def _title(monitor: Monitor, run: ProbeRun) -> str:
    """``"<name> is down: <error_type or status_code>"`` (§8.3)."""
    reason = run.error_type or (str(run.status_code) if run.status_code else run.outcome.value)
    return f"{monitor.name} is down: {reason}"


def log_applied(applied: AppliedDecision, monitor_id: uuid.UUID) -> None:
    """Log the ``incident.*`` event for an applied decision; call it after the commit."""
    event = _ACTION_EVENTS.get(applied.decision.action)
    if event is not None:
        log_event(logger, event, incident_id=str(applied.incident_id), monitor_id=str(monitor_id))


class IncidentService:
    """Apply incident decisions within the probe transaction; list, get and acknowledge."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession], clock: Clock) -> None:
        self._session_factory = session_factory
        self._clock = clock

    # --- inside the probe pipeline's transaction ------------------------------------

    @staticmethod
    async def load(session: AsyncSession, monitor: Monitor) -> IncidentContext:
        """Read the monitor's state-machine input and its open / last resolved incidents."""
        repository = IncidentRepository(session)
        open_incident = await repository.get_open(monitor.id)
        last_resolved = await repository.latest_resolved(monitor.id)
        state = MonitorState(
            status=monitor.status,
            consecutive_failures=monitor.consecutive_failures,
            consecutive_successes=monitor.consecutive_successes,
            failure_threshold=monitor.failure_threshold,
            recovery_threshold=monitor.recovery_threshold,
            reopen_cooldown_seconds=monitor.reopen_cooldown_seconds,
            has_open_incident=open_incident is not None,
            last_resolved_at=last_resolved.resolved_at if last_resolved is not None else None,
        )
        return IncidentContext(state, open_incident, last_resolved)

    async def apply(
        self,
        session: AsyncSession,
        *,
        monitor: Monitor,
        run: ProbeRun,
        context: IncidentContext,
        decision: Decision,
        now: datetime,
    ) -> AppliedDecision:
        """Apply ``decision`` (made from ``context``) for ``run``, in the caller's transaction.

        ``run`` must already be flushed. If inserting or reopening an incident violates I1
        (an OPEN incident ``context`` did not see), the change is rolled back to a savepoint,
        ``incident.conflict`` is logged, and the decision is re-evaluated once on a fresh
        context (§8.3).
        """
        repository = IncidentRepository(session)
        outcome = run.outcome
        try:
            async with session.begin_nested():
                incident = await self._apply(repository, monitor, run, context, decision, now)
        except IntegrityError as exc:
            if not is_open_incident_conflict(exc):
                raise
            log_event(
                logger,
                "incident.conflict",
                level=logging.WARNING,
                monitor_id=str(monitor.id),
                action=decision.action.value,
            )
            context = await self.load(session, monitor)
            decision = evaluate(context.state, outcome, now)
            # A fresh context sees the OPEN incident, so the retry can only EXTEND or
            # RESOLVE it: neither can violate I1 again.
            incident = await self._apply(repository, monitor, run, context, decision, now)
        return AppliedDecision(decision, incident.id if incident is not None else None)

    @staticmethod
    async def _apply(
        repository: IncidentRepository,
        monitor: Monitor,
        run: ProbeRun,
        context: IncidentContext,
        decision: Decision,
        now: datetime,
    ) -> Incident | None:
        """Write one decision's incident change (§8.3) and flush it."""
        last_error = run.error_message or run.error_type
        match decision.action:
            case Action.NONE:
                return None
            case Action.OPEN:
                return await repository.add(
                    Incident(
                        monitor_id=monitor.id,
                        status=IncidentStatus.OPEN,
                        title=_title(monitor, run),
                        opened_at=now,
                        failed_probe_count=decision.consecutive_failures,
                        last_error=last_error,
                        opening_probe_run_id=run.id,
                    )
                )
            case Action.REOPEN:
                incident = _expect(context.last_resolved, decision)
                incident.status = IncidentStatus.OPEN
                incident.resolved_at = None
                incident.resolving_probe_run_id = None
                incident.reopen_count += 1
                incident.failed_probe_count += 1
                incident.acknowledged_at = None
                incident.last_error = last_error
            case Action.EXTEND:
                incident = _expect(context.open_incident, decision)
                incident.failed_probe_count += 1
                incident.last_error = last_error
            case Action.RESOLVE:
                incident = _expect(context.open_incident, decision)
                incident.status = IncidentStatus.RESOLVED
                incident.resolved_at = now
                incident.resolving_probe_run_id = run.id
        await repository.flush()
        return incident

    # --- one unit of work each --------------------------------------------------------

    async def get(self, incident_id: uuid.UUID) -> IncidentRead:
        """Return the incident with ``incident_id`` or raise ``NotFoundError``."""
        async with unit_of_work(self._session_factory) as session:
            incident = await IncidentRepository(session).get(incident_id)
            if incident is None:
                raise _not_found(incident_id)
            return IncidentRead.model_validate(incident)

    async def list(
        self,
        *,
        status: IncidentStatus | None = None,
        monitor_id: uuid.UUID | None = None,
        limit: int = DEFAULT_PAGE_LIMIT,
        offset: int = 0,
    ) -> Page[IncidentRead]:
        """Return one page of incidents, open first, then by ``opened_at`` newest first."""
        if not 1 <= limit <= MAX_PAGE_LIMIT:
            raise DomainValidationError(f"limit must be between 1 and {MAX_PAGE_LIMIT}.")
        if offset < 0:
            raise DomainValidationError("offset must be zero or greater.")
        async with unit_of_work(self._session_factory) as session:
            incidents, total = await IncidentRepository(session).list(
                status=status, monitor_id=monitor_id, limit=limit, offset=offset
            )
            items = [IncidentRead.model_validate(incident) for incident in incidents]
        return Page[IncidentRead](items=items, total=total, limit=limit, offset=offset)

    async def acknowledge(self, incident_id: uuid.UUID) -> IncidentRead:
        """Set ``acknowledged_at``. Idempotent while open; a resolved incident is a conflict."""
        async with unit_of_work(self._session_factory) as session:
            incident = await IncidentRepository(session).get(incident_id)
            if incident is None:
                raise _not_found(incident_id)
            if incident.status is IncidentStatus.RESOLVED:
                raise ConflictError("incident_resolved", f"Incident {incident_id} is resolved.")
            changed = incident.acknowledged_at is None
            if changed:
                incident.acknowledged_at = self._clock.now()
            result = IncidentRead.model_validate(incident)
        if changed:
            log_event(
                logger,
                "incident.acknowledged",
                incident_id=str(incident_id),
                monitor_id=str(result.monitor_id),
            )
        return result


def _expect(incident: Incident | None, decision: Decision) -> Incident:
    """The incident ``decision`` acts on; its absence means the decision is not from the context."""
    if incident is None:
        msg = f"{decision.action.value} decision does not match the incident context"
        raise ValueError(msg)
    return incident
