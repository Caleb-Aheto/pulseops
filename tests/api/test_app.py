"""Tests for ``create_app`` and its lifespan (ARCHITECTURE §3 embedded worker, §10 OpenAPI)."""

from pathlib import Path

import httpx
import pytest
import respx
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncEngine
from sqlalchemy.pool import Pool
from tests.api.conftest import running_client
from tests.conftest import sqlite_url

from pulseops import __version__
from pulseops.api import app as app_module
from pulseops.api.app import create_app, create_app_from_env
from pulseops.core.clock import SystemClock
from pulseops.core.config import Settings
from pulseops.db.engine import create_engine
from pulseops.worker.runner import EMBEDDED_WORKER_ATTR, EmbeddedWorker


async def test_openapi_sets_the_title_version_and_tags(client: httpx.AsyncClient):
    response = await client.get("/openapi.json")

    assert response.status_code == 200
    spec = response.json()
    assert spec["info"]["title"] == "PulseOps"
    assert spec["info"]["version"] == __version__
    assert [tag["name"] for tag in spec["tags"]] == [
        "health",
        "monitors",
        "overview",
        "incidents",
        "audits",
        "alerts",
        "dashboard",
        "status",
    ]
    assert spec["paths"]["/api/v1/monitors"]["post"]["tags"] == ["monitors"]
    assert spec["paths"]["/readyz"]["get"]["tags"] == ["health"]
    assert spec["paths"]["/dashboard"]["get"]["tags"] == ["dashboard"]


async def test_the_lifespan_creates_the_engine_and_session_factory(app: FastAPI):
    async with running_client(app):
        assert isinstance(app.state.engine, AsyncEngine)
        async with app.state.session_factory() as session:
            assert session.bind is app.state.engine
        assert getattr(app.state, EMBEDDED_WORKER_ATTR, None) is None  # not enabled


def test_create_app_defaults_to_the_system_clock(settings: Settings):
    assert isinstance(create_app(settings).state.clock, SystemClock)


async def test_the_embedded_worker_starts_and_stops_with_the_lifespan(
    settings: Settings, engine: AsyncEngine, no_network: respx.MockRouter
):
    app = create_app(settings.model_copy(update={"embedded_worker": True}))

    async with running_client(app) as client:
        embedded = getattr(app.state, EMBEDDED_WORKER_ATTR)
        assert isinstance(embedded, EmbeddedWorker)
        scheduler = embedded.worker.scheduler
        assert scheduler.running
        assert (await client.get("/healthz")).status_code == 200

    assert not scheduler.running
    assert getattr(app.state, EMBEDDED_WORKER_ATTR) is None


async def test_a_failing_embedded_worker_start_still_disposes_the_engine(
    settings: Settings,
    empty_engine: AsyncEngine,
    no_network: respx.MockRouter,
    monkeypatch: pytest.MonkeyPatch,
):
    # No tables: the worker's startup reconcile fails, and the lifespan must not leak.
    created: list[tuple[AsyncEngine, Pool]] = []

    def recording_create_engine(settings: Settings) -> AsyncEngine:
        engine = create_engine(settings)
        created.append((engine, engine.pool))
        return engine

    monkeypatch.setattr(app_module, "create_engine", recording_create_engine)
    app = create_app(settings.model_copy(update={"embedded_worker": True}))

    with pytest.raises(Exception, match=r"no such table|does not exist"):
        await app.router.lifespan_context(app).__aenter__()

    [(engine, original_pool)] = created
    assert engine.pool is not original_pool  # `dispose()` replaced the pool
    assert getattr(app.state, EMBEDDED_WORKER_ATTR, None) is None


def test_create_app_from_env_reads_the_process_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    database = tmp_path / "env.db"
    monkeypatch.setenv("PULSEOPS_DATABASE_URL", sqlite_url(database))
    monkeypatch.chdir(tmp_path)  # away from any developer `.env`

    app = create_app_from_env()

    assert app.state.settings.database_url == sqlite_url(database)
