"""The probe pipeline: probe, persist, evaluate and apply (ARCHITECTURE §7, §8, ADR-5).

``ProbeService`` is the only writer of a monitor's runtime-state columns (invariant I7).

A scheduled probe runs the network request **outside** any transaction (the concurrency
semaphore bounds network work only, §7.1). Then one transaction locks the monitor row, inserts
the ``ProbeRun``, evaluates the incident policy, applies the decision and writes the monitor's
new status and streaks, so I3 holds at every commit (§6.4).

Manual probes are observational (ADR-5): they are persisted with ``trigger=manual`` and never
move streaks, status or incidents. They are rate limited per monitor (§8.4).

When a scheduled probe opens, reopens or resolves an incident, its alert goes to the alert outbox in
the same transaction (§8.6, ADR-18): both are saved or neither is, and it is sent after the commit,
so a webhook can neither see uncommitted state nor delay or roll back the transaction.

A scheduled probe of an ``https`` monitor also inspects its TLS certificate, concurrently with
the HTTP request (§7.3). The new expiry and alert level are written in the same transaction;
a ``tls.expiry`` alert joins it only when the level got worse. A failed inspection
changes nothing, and manual probes never inspect (ADR-5).
"""

import asyncio
import logging
import math
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import datetime

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from pulseops.core.clock import Clock
from pulseops.core.config import Settings
from pulseops.core.errors import NotFoundError, RateLimitedError
from pulseops.core.logging import log_event
from pulseops.db.models import Monitor, ProbeRun
from pulseops.domain import tls_policy
from pulseops.domain.enums import MonitorStatus, ProbeTrigger, TlsAlertLevel
from pulseops.domain.incident_policy import Decision, evaluate
from pulseops.domain.tls_policy import TlsDecision, TlsObservation
from pulseops.probes.http import HttpProber, ProbeHttpClients
from pulseops.probes.result import ProbeResult, ProbeSpec
from pulseops.probes.tls import CertificateInspector, TlsInspector
from pulseops.repositories.incidents import IncidentRepository
from pulseops.repositories.monitors import MonitorRepository
from pulseops.repositories.probe_runs import ProbeRunRepository
from pulseops.schemas.incidents import IncidentRead
from pulseops.schemas.monitors import MonitorRead
from pulseops.schemas.probes import ProbeRunRead
from pulseops.services.alerts import (
    ALERTING_ACTIONS,
    Alert,
    AlertMonitor,
    AlertQueue,
    incident_alert,
    tls_alert,
)
from pulseops.services.incidents import AppliedDecision, IncidentService, log_applied
from pulseops.services.unit_of_work import unit_of_work

logger = logging.getLogger(__name__)


def _not_found(monitor_id: uuid.UUID) -> NotFoundError:
    return NotFoundError("monitor", f"Monitor {monitor_id} not found.")


def _require(monitor: Monitor | None, monitor_id: uuid.UUID) -> Monitor:
    if monitor is None:
        raise _not_found(monitor_id)
    return monitor


def probe_spec(monitor: Monitor) -> ProbeSpec:
    """The probe-relevant part of ``monitor``'s configuration."""
    return ProbeSpec(
        url=monitor.url,
        method=monitor.method,
        expected_status_codes=frozenset(monitor.expected_status_codes),
        keyword=monitor.keyword,
        timeout_seconds=monitor.timeout_seconds,
        interval_seconds=monitor.interval_seconds,
        follow_redirects=monitor.follow_redirects,
        verify_tls=monitor.verify_tls,
    )


def _probe_run(monitor_id: uuid.UUID, result: ProbeResult, trigger: ProbeTrigger) -> ProbeRun:
    return ProbeRun(
        monitor_id=monitor_id,
        trigger=trigger,
        started_at=result.started_at,
        finished_at=result.finished_at,
        duration_ms=result.duration_ms,
        outcome=result.outcome,
        status_code=result.status_code,
        error_type=result.error_type,
        error_message=result.error_message,
        response_bytes=result.response_bytes,
        attempts=result.attempts,
    )


def _write_runtime_state(monitor: Monitor, decision: Decision, now: datetime) -> None:
    """Write the decision's status and streaks; ``last_probe_at`` always moves (§8.3).

    ``updated_at`` moves with it: the overdue rule measures from there (§8.7).
    """
    if decision.status != monitor.status:
        monitor.last_status_change_at = now
    monitor.status = decision.status
    monitor.consecutive_failures = decision.consecutive_failures
    monitor.consecutive_successes = decision.consecutive_successes
    monitor.last_probe_at = now
    monitor.updated_at = now


async def _incident_alert(
    session: AsyncSession, monitor: Monitor, applied: AppliedDecision, now: datetime
) -> Alert | None:
    """The alert for ``applied`` (OPEN, REOPEN or RESOLVE only), read inside the transaction."""
    if applied.decision.action not in ALERTING_ACTIONS or applied.incident_id is None:
        return None
    incident = await IncidentRepository(session).get(applied.incident_id)
    if incident is None:
        return None
    return incident_alert(
        applied.decision.action,
        AlertMonitor(monitor.id, monitor.name, monitor.url),
        IncidentRead.model_validate(incident),
        now,
    )


def _write_tls_state(
    monitor: Monitor, observation: TlsObservation | None, now: datetime
) -> TlsDecision | None:
    """Apply one TLS inspection to the monitor (§7.3); ``None`` leaves the state unchanged."""
    if observation is None:
        return None
    decision = tls_policy.evaluate(
        monitor.tls_alert_level, monitor.tls_expires_at, observation, now
    )
    monitor.tls_expires_at = decision.expires_at
    monitor.tls_alert_level = decision.level
    return decision


def _log_tls_change(
    monitor_id: uuid.UUID, previous: TlsAlertLevel, decision: TlsDecision | None
) -> None:
    if decision is None or decision.level is previous:
        return
    log_event(
        logger,
        "tls.level_changed",
        monitor_id=str(monitor_id),
        previous_level=previous.value,
        alert_level=decision.level.value,
        expires_at=decision.expires_at.isoformat() if decision.expires_at else None,
    )


def _log_completed(run: ProbeRunRead) -> None:
    log_event(
        logger,
        "probe.completed",
        monitor_id=str(run.monitor_id),
        outcome=run.outcome.value,
        status_code=run.status_code,
        duration_ms=run.duration_ms,
        attempts=run.attempts,
        trigger=run.trigger.value,
    )


class ProbeService:
    """Run scheduled and manual probes and reset streaks. One transaction per write."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        prober: HttpProber,
        clock: Clock,
        settings: Settings,
        *,
        alerts: AlertQueue | None = None,
        tls_inspector: CertificateInspector | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._prober = prober
        self._clock = clock
        self._settings = settings
        self._incidents = IncidentService(session_factory, clock)
        self._alerts = alerts  # None: no webhook, so no alerts
        # None: no TLS inspection at all, and the stored TLS state is never touched.
        self._tls_inspector = tls_inspector

    async def run_scheduled(self, monitor_id: uuid.UUID) -> ProbeRunRead:
        """Probe the monitor and apply the outcome to its streaks, status and incidents (§8).

        An ``https`` monitor's TLS certificate is inspected at the same time (§7.3).
        """
        async with unit_of_work(self._session_factory) as session:
            spec = probe_spec(
                _require(await MonitorRepository(session).get(monitor_id), monitor_id)
            )
        result, observation = await self._probe_and_inspect(spec)

        async with unit_of_work(self._session_factory) as session:
            monitor = _require(
                await MonitorRepository(session).get_for_update(monitor_id), monitor_id
            )
            now = self._clock.now()
            run = await ProbeRunRepository(session).add(
                _probe_run(monitor_id, result, ProbeTrigger.SCHEDULED)
            )
            context = await IncidentService.load(session, monitor)
            applied = await self._incidents.apply(
                session,
                monitor=monitor,
                run=run,
                context=context,
                decision=evaluate(context.state, result.outcome, now),
                now=now,
            )
            _write_runtime_state(monitor, applied.decision, now)
            previous_tls_level = monitor.tls_alert_level
            tls_decision = _write_tls_state(monitor, observation, now)
            read = ProbeRunRead.model_validate(run)
            alerts = [await _incident_alert(session, monitor, applied, now)]
            if tls_decision is not None and tls_decision.alert:
                alerts.append(
                    tls_alert(
                        AlertMonitor(monitor.id, monitor.name, monitor.url),
                        tls_decision.level,
                        tls_decision.expires_at,
                        now,
                    )
                )
            for alert in alerts:
                if alert is not None and self._alerts is not None:
                    await self._alerts.enqueue(session, alert)
        # Committed: only now may the outside world hear about it (§8.6).
        _log_completed(read)
        log_applied(applied, monitor_id)
        _log_tls_change(monitor_id, previous_tls_level, tls_decision)
        return read

    async def _probe_and_inspect(
        self, spec: ProbeSpec
    ) -> tuple[ProbeResult, TlsObservation | None]:
        """Run the HTTP probe and, when configured, the TLS inspection concurrently.

        Neither raises (except ``CancelledError``), so one can never cost the other its result.
        """
        if self._tls_inspector is None:
            return await self._prober.probe(spec), None
        result, observation = await asyncio.gather(
            self._prober.probe(spec), self._tls_inspector.inspect(spec)
        )
        return result, observation

    async def run_manual(self, monitor_id: uuid.UUID, *, force: bool = False) -> ProbeRunRead:
        """Probe the monitor and persist the run with ``trigger=manual``; no state effects.

        Within ``manual_probe_cooldown_seconds`` of the latest manual run this raises
        ``RateLimitedError`` with ``retry_after`` = the remaining seconds, rounded up, unless
        ``force`` is set (§8.4). Paused monitors may be probed manually.
        """
        async with unit_of_work(self._session_factory) as session:
            monitor = _require(await MonitorRepository(session).get(monitor_id), monitor_id)
            if not force:
                await self._check_manual_cooldown(ProbeRunRepository(session), monitor_id)
            spec = probe_spec(monitor)
        result = await self._prober.probe(spec)

        async with unit_of_work(self._session_factory) as session:
            # The monitor may have been deleted while the probe ran.
            _require(await MonitorRepository(session).get(monitor_id), monitor_id)
            run = await ProbeRunRepository(session).add(
                _probe_run(monitor_id, result, ProbeTrigger.MANUAL)
            )
            read = ProbeRunRead.model_validate(run)
        _log_completed(read)
        return read

    async def _check_manual_cooldown(
        self, repository: ProbeRunRepository, monitor_id: uuid.UUID
    ) -> None:
        cooldown = self._settings.manual_probe_cooldown_seconds
        latest = await repository.latest_started_at(monitor_id, ProbeTrigger.MANUAL)
        if latest is None:
            return
        remaining = cooldown - (self._clock.now() - latest).total_seconds()
        if remaining > 0:
            retry_after = math.ceil(remaining)
            raise RateLimitedError(
                retry_after,
                f"A manual probe of this monitor ran less than {cooldown}s ago; "
                f"retry after {retry_after} seconds.",
            )

    async def reset_streaks(self, monitor_id: uuid.UUID) -> MonitorRead:
        """Zero both streaks; status becomes ``DOWN`` if an incident is open, else ``UNKNOWN``.

        The scheduler calls this when it (re-)adds a monitor's job (§8.4). ``updated_at`` always
        moves, so a monitor just scheduled gets a full allowance before it is overdue (§8.7).
        """
        async with unit_of_work(self._session_factory) as session:
            monitor = _require(
                await MonitorRepository(session).get_for_update(monitor_id), monitor_id
            )
            has_open_incident = await IncidentRepository(session).get_open(monitor_id) is not None
            status = MonitorStatus.DOWN if has_open_incident else MonitorStatus.UNKNOWN
            now = self._clock.now()
            if status != monitor.status:
                monitor.last_status_change_at = now
            monitor.status = status
            monitor.consecutive_failures = 0
            monitor.consecutive_successes = 0
            monitor.updated_at = now
            return MonitorRead.model_validate(monitor)


@asynccontextmanager
async def open_probe_service(
    session_factory: async_sessionmaker[AsyncSession],
    settings: Settings,
    clock: Clock,
    *,
    alerts: AlertQueue | None = None,
) -> AsyncIterator[ProbeService]:
    """Yield a ``ProbeService`` backed by the shared probe HTTP clients; close them afterwards.

    The CLI and the worker build the service here because they may not import ``probes``
    (§4). ``alerts`` queues the incident and TLS expiry alerts of scheduled probes (§8.6),
    whose ``https`` targets get a TLS certificate inspection (§7.3).
    """
    async with ProbeHttpClients(settings) as clients:
        prober = HttpProber(
            verified_client=clients.verified,
            unverified_client=clients.unverified,
            settings=settings,
            clock=clock,
        )
        inspector = TlsInspector(max_concurrent=settings.max_concurrent_probes)
        yield ProbeService(
            session_factory, prober, clock, settings, alerts=alerts, tls_inspector=inspector
        )
