"""Tests for ``/healthz`` and ``/readyz`` (ARCHITECTURE §10 rows 1-2, §9.3 readiness)."""

from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncEngine
from tests.api.conftest import assert_problem, running_client
from tests.conftest import FrozenClock, sqlite_url

from pulseops.api.app import create_app
from pulseops.core.config import Settings
from pulseops.db import migrate
from pulseops.db.engine import create_session_factory
from pulseops.services.worker_heartbeat import WorkerHeartbeatService


async def test_healthz_returns_200_ok(settings: Settings, empty_engine: AsyncEngine):
    async with running_client(create_app(settings)) as client:
        response = await client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["X-Request-ID"]


async def test_readyz_is_503_migrations_pending_before_db_upgrade_and_200_after(
    settings: Settings, empty_engine: AsyncEngine, frozen_clock: FrozenClock
):
    async with running_client(create_app(settings, clock=frozen_clock)) as client:
        before = await client.get("/readyz")
        await migrate.upgrade(empty_engine)  # what `pulseops db upgrade` runs
        after = await client.get("/readyz")

    body = assert_problem(before, 503, "migrations_pending")
    assert body["title"] == "Service Unavailable"
    assert after.status_code == 200
    assert after.json() == {
        "status": "ready",
        "revision": migrate.head_revision(),
        "worker": "never",
        "worker_last_seen_at": None,
        "generated_at": "2026-01-01T12:00:00Z",
    }


async def test_readyz_reports_a_live_and_a_stale_worker_and_stays_200(
    settings: Settings, empty_engine: AsyncEngine, frozen_clock: FrozenClock
):
    await migrate.upgrade(empty_engine)
    await WorkerHeartbeatService(create_session_factory(empty_engine), frozen_clock).beat()

    async with running_client(create_app(settings, clock=frozen_clock)) as client:
        live = await client.get("/readyz")
        frozen_clock.advance(61)
        stale = await client.get("/readyz")

    # Compose starts the worker only once the API is healthy, so this must never be a 503 (§3).
    assert live.status_code == stale.status_code == 200
    ready = {"status": "ready", "revision": migrate.head_revision()}
    seen = {"worker_last_seen_at": "2026-01-01T12:00:00Z"}
    assert live.json() == ready | seen | {"worker": "ok", "generated_at": "2026-01-01T12:00:00Z"}
    assert stale.json() == ready | seen | {
        "worker": "stale",
        "generated_at": "2026-01-01T12:01:01Z",
    }


async def test_readyz_is_503_database_unavailable_when_the_database_cannot_be_opened(
    tmp_path: Path,
):
    unreachable = Settings(
        _env_file=None, env="test", database_url=sqlite_url(tmp_path / "missing" / "x.db")
    )

    async with running_client(create_app(unreachable)) as client:
        response = await client.get("/readyz")

    assert_problem(response, 503, "database_unavailable")
