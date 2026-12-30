"""The FastAPI application factory and its lifespan (ARCHITECTURE §3, §9.2, §10).

The lifespan owns the engine and session factory, and, with ``embedded_worker`` set, a
scheduler running inside the API process (single API process only, §3).
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Final

from fastapi import Depends, FastAPI

from pulseops import __version__
from pulseops.api.deps import require_public_status, require_token
from pulseops.api.errors import register_error_handlers
from pulseops.api.middleware import RequestIdMiddleware
from pulseops.api.routers import (
    alerts,
    audits,
    dashboard,
    favicon,
    health,
    incidents,
    monitors,
    overview,
    public,
    status_page,
)
from pulseops.core.clock import Clock, SystemClock
from pulseops.core.config import Settings, get_settings
from pulseops.core.logging import configure_logging
from pulseops.db.engine import create_engine, create_session_factory
from pulseops.worker.runner import start_embedded, stop_embedded

API_PREFIX: Final = "/api/v1"
TITLE: Final = "PulseOps"
DESCRIPTION: Final = "Service telemetry, log audit and synthetic uptime engine."
OPENAPI_TAGS: Final = [
    {"name": "health", "description": "Liveness and readiness probes. Always unauthenticated."},
    {
        "name": "monitors",
        "description": "Monitor configuration, pause and resume, manual probes and telemetry.",
    },
    {
        "name": "overview",
        "description": "Every monitor with its uptime, latency and latest checks, in one request.",
    },
    {"name": "incidents", "description": "Incidents opened by failing monitors."},
    {"name": "audits", "description": "Log audits: upload a log file and read its report."},
    {
        "name": "alerts",
        "description": "Webhook alert delivery history, and a test alert through the same "
        "delivery and retry pipeline.",
    },
    {
        "name": "dashboard",
        "description": "The built-in web dashboard page. Unauthenticated: it holds no data and "
        "calls /api/v1 with the bearer token entered in the browser.",
    },
    {
        "name": "status",
        "description": "The public, read-only status page and its anonymous data: monitor names, "
        "states, uptime and open incidents only. Off with PULSEOPS_PUBLIC_STATUS_ENABLED=false.",
    },
]


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Create the engine and session factory; start and stop the embedded worker if enabled."""
    settings: Settings = app.state.settings
    engine = create_engine(settings)
    app.state.engine = engine
    app.state.session_factory = create_session_factory(engine)
    try:
        if settings.embedded_worker:
            await start_embedded(app.state, clock=app.state.clock)
        try:
            yield
        finally:
            await stop_embedded(app.state)
    finally:
        await engine.dispose()


def create_app(settings: Settings, *, clock: Clock | None = None) -> FastAPI:
    """Build the API for ``settings``: routes, auth, request ids and problem+json errors."""
    app = FastAPI(
        title=TITLE,
        version=__version__,
        description=DESCRIPTION,
        openapi_tags=OPENAPI_TAGS,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.clock = clock if clock is not None else SystemClock()
    app.add_middleware(RequestIdMiddleware)
    register_error_handlers(app)
    app.include_router(health.router)
    app.include_router(dashboard.router)
    app.include_router(favicon.router)
    # Public status (§10.3, ADR-14): no bearer token, but switchable off. `/api/v1/public/*`
    # is the only part of `/api/v1` without `require_token`.
    public_only = [Depends(require_public_status)]
    app.include_router(status_page.router, dependencies=public_only)
    app.include_router(public.router, prefix=API_PREFIX, dependencies=public_only)
    for router in (
        monitors.router,
        overview.router,
        incidents.router,
        audits.router,
        alerts.router,
    ):
        app.include_router(router, prefix=API_PREFIX, dependencies=[Depends(require_token)])
    return app


def create_app_from_env() -> FastAPI:
    """Uvicorn factory for multi-process ``serve --workers N``: settings and logging from env."""
    settings = get_settings()
    configure_logging(settings)
    return create_app(settings)
