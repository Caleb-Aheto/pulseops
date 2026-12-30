"""FastAPI dependencies: settings, session factory, clock, services and bearer auth (§10, §15).

``create_app`` stores ``settings`` and ``clock`` on ``app.state``; the lifespan adds ``engine``
and ``session_factory``. Services open their own unit of work per call (§6.5), so routes get
the session *factory*, never a shared session.
"""

import secrets
from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from pulseops.core.clock import Clock
from pulseops.core.config import Settings
from pulseops.core.errors import AuthenticationError, NotFoundError
from pulseops.services.alert_deliveries import AlertDeliveryService
from pulseops.services.audits import AuditService
from pulseops.services.incidents import IncidentService
from pulseops.services.monitors import MonitorService
from pulseops.services.overview import OverviewService
from pulseops.services.probing import ProbeService, open_probe_service
from pulseops.services.public_status import PublicStatusService
from pulseops.services.uptime import UptimeService
from pulseops.services.worker_heartbeat import WorkerHeartbeatService


def get_settings(request: Request) -> Settings:
    """The settings the app was created with."""
    settings: Settings = request.app.state.settings
    return settings


def get_clock(request: Request) -> Clock:
    """The clock the app was created with."""
    clock: Clock = request.app.state.clock
    return clock


def get_engine(request: Request) -> AsyncEngine:
    """The engine the lifespan created."""
    engine: AsyncEngine = request.app.state.engine
    return engine


def get_session_factory(request: Request) -> async_sessionmaker[AsyncSession]:
    """The session factory the lifespan created (one unit of work per service call)."""
    session_factory: async_sessionmaker[AsyncSession] = request.app.state.session_factory
    return session_factory


type SettingsDep = Annotated[Settings, Depends(get_settings)]
type ClockDep = Annotated[Clock, Depends(get_clock)]
type EngineDep = Annotated[AsyncEngine, Depends(get_engine)]
type SessionDep = Annotated[async_sessionmaker[AsyncSession], Depends(get_session_factory)]


def get_monitor_service(session_factory: SessionDep, clock: ClockDep) -> MonitorService:
    """A ``MonitorService`` on the app's session factory and clock."""
    return MonitorService(session_factory, clock)


async def get_probe_service(
    session_factory: SessionDep, settings: SettingsDep, clock: ClockDep
) -> AsyncIterator[ProbeService]:
    """A ``ProbeService`` with its own probe HTTP clients, closed after the response."""
    async with open_probe_service(session_factory, settings, clock) as service:
        yield service


def get_uptime_service(session_factory: SessionDep, clock: ClockDep) -> UptimeService:
    """An ``UptimeService`` on the app's session factory and clock."""
    return UptimeService(session_factory, clock)


def get_overview_service(session_factory: SessionDep, clock: ClockDep) -> OverviewService:
    """An ``OverviewService`` on the app's session factory and clock."""
    return OverviewService(session_factory, clock)


def get_incident_service(session_factory: SessionDep, clock: ClockDep) -> IncidentService:
    """An ``IncidentService`` on the app's session factory and clock."""
    return IncidentService(session_factory, clock)


def get_audit_service(
    session_factory: SessionDep, clock: ClockDep, settings: SettingsDep
) -> AuditService:
    """An ``AuditService`` on the app's session factory, clock and audit settings."""
    return AuditService(session_factory, clock, settings)


def get_alert_delivery_service(
    session_factory: SessionDep, clock: ClockDep, settings: SettingsDep
) -> AlertDeliveryService:
    """An ``AlertDeliveryService`` on the app's session factory, clock and webhook setting."""
    return AlertDeliveryService(session_factory, clock, settings)


def get_public_status_service(session_factory: SessionDep, clock: ClockDep) -> PublicStatusService:
    """A ``PublicStatusService`` on the app's session factory and clock."""
    return PublicStatusService(session_factory, clock)


def get_worker_heartbeat_service(
    session_factory: SessionDep, clock: ClockDep
) -> WorkerHeartbeatService:
    """A ``WorkerHeartbeatService`` on the app's session factory and clock."""
    return WorkerHeartbeatService(session_factory, clock)


type MonitorServiceDep = Annotated[MonitorService, Depends(get_monitor_service)]
type ProbeServiceDep = Annotated[ProbeService, Depends(get_probe_service)]
type UptimeServiceDep = Annotated[UptimeService, Depends(get_uptime_service)]
type OverviewServiceDep = Annotated[OverviewService, Depends(get_overview_service)]
type IncidentServiceDep = Annotated[IncidentService, Depends(get_incident_service)]
type AuditServiceDep = Annotated[AuditService, Depends(get_audit_service)]
type AlertDeliveryServiceDep = Annotated[AlertDeliveryService, Depends(get_alert_delivery_service)]
type PublicStatusServiceDep = Annotated[PublicStatusService, Depends(get_public_status_service)]
type WorkerHeartbeatServiceDep = Annotated[
    WorkerHeartbeatService, Depends(get_worker_heartbeat_service)
]

# `auto_error=False`: a missing or malformed header reaches `require_token`, which raises the
# §9.1 `AuthenticationError` (401 problem+json) instead of FastAPI's own error body.
bearer_scheme = HTTPBearer(auto_error=False, description="PULSEOPS_API_TOKEN")


def require_token(
    settings: SettingsDep,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer_scheme)],
) -> None:
    """Require ``Authorization: Bearer <PULSEOPS_API_TOKEN>`` when a token is configured.

    The comparison is constant-time (``secrets.compare_digest``) on UTF-8 bytes, so a
    non-ASCII header is rejected with 401 rather than raising ``TypeError``.
    """
    if settings.api_token is None:
        return
    expected = settings.api_token.get_secret_value().encode()
    supplied = credentials.credentials.encode() if credentials is not None else b""
    if credentials is None or not secrets.compare_digest(supplied, expected):
        raise AuthenticationError


def require_public_status(settings: SettingsDep) -> None:
    """Hide ``/status`` and ``/api/v1/public/status`` unless ``PUBLIC_STATUS_ENABLED`` (§10.3)."""
    if not settings.public_status_enabled:
        raise NotFoundError("status_page", "The public status page is disabled.")
