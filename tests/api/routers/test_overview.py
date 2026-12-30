"""``GET /api/v1/overview`` (ARCHITECTURE §10 row 24, ADR-17)."""

from datetime import timedelta

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from tests.api.conftest import assert_problem, bearer, running_client, with_token
from tests.conftest import FROZEN_START, FrozenClock

from pulseops.api.app import create_app
from pulseops.core.config import Settings
from pulseops.db.models import Monitor, ProbeRun
from pulseops.domain.enums import ProbeOutcome, UptimeWindow

type SessionFactory = async_sessionmaker[AsyncSession]


async def _seed(session_factory: SessionFactory, *names: str) -> None:
    async with session_factory() as session, session.begin():
        for name in names:
            monitor = Monitor(
                name=name,
                url=f"https://{name}.example.test/health",
                created_at=FROZEN_START,
                updated_at=FROZEN_START,
            )
            session.add(monitor)
            await session.flush()
            started_at = FROZEN_START - timedelta(minutes=5)
            session.add(
                ProbeRun(
                    monitor_id=monitor.id,
                    started_at=started_at,
                    finished_at=started_at,
                    duration_ms=42,
                    outcome=ProbeOutcome.SUCCESS,
                    status_code=200,
                )
            )


async def test_it_returns_the_documented_shape(
    client: httpx.AsyncClient, session_factory: SessionFactory
):
    await _seed(session_factory, "edge")

    response = await client.get("/api/v1/overview")

    assert response.status_code == 200
    body = response.json()
    [item] = body.pop("items")
    assert body == {
        "total": 1,
        "limit": 50,
        "offset": 0,
        "window": "24h",
        "start": "2025-12-31T12:00:00Z",
        "end": "2026-01-01T12:00:00Z",
    }
    assert set(item) == {"monitor", "uptime", "recent_runs"}
    [run] = item["recent_runs"]
    assert item["uptime"] == {
        "total_probes": 1,
        "successful_probes": 1,
        "uptime_pct": 100.0,
        "latency_ms": {"p50": 42, "p95": 42, "p99": 42},
    }
    assert run.pop("id")
    assert run == {
        "trigger": "scheduled",
        "outcome": "success",
        "started_at": "2026-01-01T11:55:00Z",
        "duration_ms": 42,
        "status_code": 200,
        "error_type": None,
    }
    # The same monitor object as GET /api/v1/monitors, which other clients keep using.
    assert item["monitor"] == (await client.get("/api/v1/monitors")).json()["items"][0]


@pytest.mark.parametrize("window", list(UptimeWindow))
async def test_it_accepts_every_window_of_the_uptime_route(
    client: httpx.AsyncClient, window: UptimeWindow
):
    response = await client.get("/api/v1/overview", params={"window": window.value})

    assert response.status_code == 200
    assert response.json()["window"] == window.value


async def test_it_pages(client: httpx.AsyncClient, session_factory: SessionFactory):
    await _seed(session_factory, "bravo", "alpha")

    bodies = [
        (await client.get("/api/v1/overview", params={"limit": 1, "offset": offset})).json()
        for offset in (0, 1)
    ]

    assert [body["items"][0]["monitor"]["name"] for body in bodies] == ["alpha", "bravo"]
    assert [body["total"] for body in bodies] == [2, 2]


@pytest.mark.parametrize("params", [{"window": "2h"}, {"limit": 0}, {"limit": 201}, {"offset": -1}])
async def test_bad_parameters_are_rejected(client: httpx.AsyncClient, params: dict[str, str | int]):
    assert_problem(await client.get("/api/v1/overview", params=params), 422, "validation_error")


async def test_it_needs_the_bearer_token(
    settings: Settings, engine: AsyncEngine, frozen_clock: FrozenClock
):
    app = create_app(with_token(settings), clock=frozen_clock)
    async with running_client(app) as client:
        assert_problem(await client.get("/api/v1/overview"), 401, "unauthorized")
        assert (await client.get("/api/v1/overview", headers=bearer())).status_code == 200
