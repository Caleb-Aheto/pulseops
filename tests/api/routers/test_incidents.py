"""Tests for the incident routes, ARCHITECTURE §10 rows 13-15: each success and each listed error.

The 401 column of every row is covered in ``tests/api/test_deps.py``.
"""

import uuid
from datetime import datetime, timedelta

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from tests.api.conftest import assert_problem
from tests.conftest import FROZEN_START, FrozenClock

from pulseops.db.models import Incident, Monitor
from pulseops.domain.enums import IncidentStatus

type SessionFactory = async_sessionmaker[AsyncSession]

INCIDENTS = "/api/v1/incidents"
MISSING_ID = uuid.UUID("00000000-0000-4000-8000-000000000000")


def _monitor(name: str) -> Monitor:
    return Monitor(
        id=uuid.uuid4(),
        name=name,
        url=f"https://{name}.example.test/health",
        created_at=FROZEN_START - timedelta(days=1),
        updated_at=FROZEN_START - timedelta(days=1),
    )


def _incident(monitor: Monitor, opened_ago: timedelta, *, resolved: bool = False) -> Incident:
    opened_at = FROZEN_START - opened_ago
    return Incident(
        id=uuid.uuid4(),
        monitor_id=monitor.id,
        title=f"{monitor.name} is down: timeout",
        status=IncidentStatus.RESOLVED if resolved else IncidentStatus.OPEN,
        opened_at=opened_at,
        resolved_at=opened_at + timedelta(minutes=5) if resolved else None,
        failed_probe_count=3,
    )


async def _seed(session_factory: SessionFactory, *rows: Monitor | Incident) -> None:
    async with session_factory() as session, session.begin():
        session.add_all(rows)


class Seeded:
    """``ids`` maps incident labels to incident ids; ``monitors`` maps names to monitor ids."""

    def __init__(self, ids: dict[str, str], monitors: dict[str, str]) -> None:
        self.ids = ids
        self.monitors = monitors


@pytest.fixture
async def seeded(session_factory: SessionFactory) -> Seeded:
    """``payments`` has an open incident (2 h ago) and two resolved ones (1 h and 3 h ago);
    ``search`` has an open one (5 h ago). At most one OPEN per monitor (I1)."""
    payments, search = _monitor("payments-api"), _monitor("search-api")
    incidents = {
        "payments-open-2h": _incident(payments, timedelta(hours=2)),
        "payments-resolved-1h": _incident(payments, timedelta(hours=1), resolved=True),
        "payments-resolved-3h": _incident(payments, timedelta(hours=3), resolved=True),
        "search-open-5h": _incident(search, timedelta(hours=5)),
    }
    await _seed(session_factory, payments, search)
    await _seed(session_factory, *incidents.values())
    return Seeded(
        {label: str(incident.id) for label, incident in incidents.items()},
        {"payments": str(payments.id), "search": str(search.id)},
    )


def _labels(seeded: Seeded, body: dict[str, object]) -> list[str]:
    by_id = {incident_id: label for label, incident_id in seeded.ids.items()}
    items = body["items"]
    assert isinstance(items, list)
    return [by_id[item["id"]] for item in items]


# --- row 13: GET /incidents ----------------------------------------------------------------


async def test_list_orders_open_first_then_opened_at_newest_first(
    client: httpx.AsyncClient, seeded: Seeded
):
    response = await client.get(INCIDENTS)

    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 4
    assert _labels(seeded, body) == [
        "payments-open-2h",
        "search-open-5h",
        "payments-resolved-1h",
        "payments-resolved-3h",
    ]


async def test_list_pages_with_limit_and_offset(client: httpx.AsyncClient, seeded: Seeded):
    response = await client.get(INCIDENTS, params={"limit": 2, "offset": 1})

    body = response.json()
    assert (body["total"], body["limit"], body["offset"]) == (4, 2, 1)
    assert _labels(seeded, body) == ["search-open-5h", "payments-resolved-1h"]


async def test_list_filters_by_status_and_monitor(client: httpx.AsyncClient, seeded: Seeded):
    resolved = await client.get(INCIDENTS, params={"status": "resolved"})
    search = await client.get(INCIDENTS, params={"monitor_id": seeded.monitors["search"]})
    payments_open = await client.get(
        INCIDENTS, params={"monitor_id": seeded.monitors["payments"], "status": "open"}
    )

    assert _labels(seeded, resolved.json()) == ["payments-resolved-1h", "payments-resolved-3h"]
    assert _labels(seeded, search.json()) == ["search-open-5h"]
    assert _labels(seeded, payments_open.json()) == ["payments-open-2h"]


async def test_list_defaults_to_an_empty_page(client: httpx.AsyncClient):
    response = await client.get(INCIDENTS)

    assert response.json() == {"items": [], "total": 0, "limit": 50, "offset": 0}


@pytest.mark.parametrize(
    "params",
    [{"status": "sideways"}, {"monitor_id": "not-a-uuid"}, {"limit": 0}, {"offset": -1}],
)
async def test_list_with_an_invalid_query_returns_422(
    client: httpx.AsyncClient, params: dict[str, object]
):
    response = await client.get(INCIDENTS, params=params)

    body = assert_problem(response, 422, "validation_error")
    [issue] = body["errors"]
    assert issue["loc"] == ["query", next(iter(params))]


# --- row 14: GET /incidents/{id} -----------------------------------------------------------


async def test_get_returns_the_incident(client: httpx.AsyncClient, seeded: Seeded):
    incident_id = seeded.ids["payments-open-2h"]

    response = await client.get(f"{INCIDENTS}/{incident_id}")

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == incident_id
    assert body["monitor_id"] == seeded.monitors["payments"]
    assert body["status"] == "open"
    assert datetime.fromisoformat(body["opened_at"]) == FROZEN_START - timedelta(hours=2)
    assert body["acknowledged_at"] is None


async def test_get_an_unknown_incident_returns_404(client: httpx.AsyncClient):
    response = await client.get(f"{INCIDENTS}/{MISSING_ID}")

    assert_problem(response, 404, "incident_not_found")


# --- row 15: POST /incidents/{id}/acknowledge ----------------------------------------------


async def test_acknowledge_sets_acknowledged_at_idempotently(
    client: httpx.AsyncClient, seeded: Seeded, frozen_clock: FrozenClock
):
    incident_id = seeded.ids["payments-open-2h"]

    first = await client.post(f"{INCIDENTS}/{incident_id}/acknowledge")
    frozen_clock.advance(60)
    second = await client.post(f"{INCIDENTS}/{incident_id}/acknowledge")

    assert first.status_code == 200
    assert datetime.fromisoformat(first.json()["acknowledged_at"]) == FROZEN_START
    assert second.status_code == 200
    assert second.json()["acknowledged_at"] == first.json()["acknowledged_at"]


async def test_acknowledge_a_resolved_incident_returns_409_incident_resolved(
    client: httpx.AsyncClient, seeded: Seeded
):
    incident_id = seeded.ids["payments-resolved-1h"]

    response = await client.post(f"{INCIDENTS}/{incident_id}/acknowledge")

    assert_problem(response, 409, "incident_resolved")
    unchanged = await client.get(f"{INCIDENTS}/{incident_id}")
    assert unchanged.json()["acknowledged_at"] is None


async def test_acknowledge_an_unknown_incident_returns_404(client: httpx.AsyncClient):
    response = await client.post(f"{INCIDENTS}/{MISSING_ID}/acknowledge")

    assert_problem(response, 404, "incident_not_found")
