"""Tests for the monitor routes, ARCHITECTURE §10 rows 3-12: each success and each listed error.

The 401 column of every row is covered in ``tests/api/test_deps.py``.
"""

import uuid
from datetime import datetime, timedelta
from typing import Any

import httpx
import pytest
import respx
from sqlalchemy import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from tests.api.conftest import assert_problem
from tests.conftest import FROZEN_START, FrozenClock

from pulseops.core.config import Settings
from pulseops.db.models import AlertDelivery, Incident, Monitor, ProbeRun
from pulseops.domain.enums import (
    AlertDeliveryStatus,
    AlertEvent,
    IncidentStatus,
    ProbeOutcome,
    ProbeTrigger,
    Severity,
    TlsAlertLevel,
)

type SessionFactory = async_sessionmaker[AsyncSession]

MONITORS = "/api/v1/monitors"
MISSING_ID = uuid.UUID("00000000-0000-4000-8000-000000000000")


async def create(client: httpx.AsyncClient, name: str, **values: object) -> dict[str, object]:
    """Create a monitor through the API and return its body."""
    response = await client.post(
        MONITORS, json={"name": name, "url": f"https://{name}.example.test/health"} | values
    )
    assert response.status_code == 201, response.text
    return response.json()


# --- row 3: GET /monitors ------------------------------------------------------------------


async def test_list_returns_a_page_of_monitors_ordered_by_name(client: httpx.AsyncClient):
    for name in ("charlie", "alpha", "bravo"):
        await create(client, name)

    response = await client.get(MONITORS, params={"limit": 2, "offset": 1})

    assert response.status_code == 200
    body = response.json()
    assert [item["name"] for item in body["items"]] == ["bravo", "charlie"]
    assert (body["total"], body["limit"], body["offset"]) == (3, 2, 1)


async def test_list_defaults_to_limit_50_offset_0(client: httpx.AsyncClient):
    response = await client.get(MONITORS)

    assert response.status_code == 200
    assert response.json() == {"items": [], "total": 0, "limit": 50, "offset": 0}


async def test_list_filters_by_enabled_and_status(client: httpx.AsyncClient):
    await create(client, "running")
    await create(client, "stopped", enabled=False)

    disabled = await client.get(MONITORS, params={"enabled": "false"})
    unknown = await client.get(MONITORS, params={"status": "unknown", "enabled": "true"})
    down = await client.get(MONITORS, params={"status": "down"})

    assert [item["name"] for item in disabled.json()["items"]] == ["stopped"]
    assert [item["name"] for item in unknown.json()["items"]] == ["running"]
    assert down.json()["total"] == 0


@pytest.mark.parametrize(
    "params",
    [{"limit": 0}, {"limit": 201}, {"offset": -1}, {"status": "sideways"}, {"enabled": "maybe"}],
)
async def test_list_rejects_invalid_query_parameters_with_422(
    client: httpx.AsyncClient, params: dict[str, object]
):
    response = await client.get(MONITORS, params=params)

    body = assert_problem(response, 422, "validation_error")
    [issue] = body["errors"]
    assert issue["loc"] == ["query", next(iter(params))]


# --- row 4: POST /monitors -----------------------------------------------------------------


async def test_create_returns_201_with_location_and_the_monitor(client: httpx.AsyncClient):
    response = await client.post(
        MONITORS,
        json={"name": "payments-api", "url": "https://payments.example.test/health"},
    )

    assert response.status_code == 201
    body = response.json()
    assert response.headers["Location"] == f"{MONITORS}/{body['id']}"
    assert body["name"] == "payments-api"
    assert body["status"] == "unknown"
    assert body["expected_status_codes"] == [200]
    assert body["created_at"] == "2026-01-01T12:00:00Z"  # frozen clock, ISO-8601 with Z
    fetched = await client.get(response.headers["Location"])
    assert fetched.json() == body


async def test_create_with_a_taken_name_returns_409_monitor_name_taken(
    client: httpx.AsyncClient,
):
    await create(client, "dup")

    response = await client.post(MONITORS, json={"name": "dup", "url": "https://other.test/"})

    body = assert_problem(response, 409, "monitor_name_taken")
    assert body["title"] == "Conflict"
    assert "dup" in body["detail"]


@pytest.mark.parametrize(
    ("payload", "loc"),
    [
        ({"name": "Bad Name", "url": "https://x.test/"}, ["body", "name"]),
        ({"name": "ok", "url": "ftp://x.test/"}, ["body", "url"]),
        ({"name": "ok", "url": "https://x.test/", "colour": "red"}, ["body", "colour"]),
        ({"name": "ok"}, ["body", "url"]),
        ({"name": "ok", "url": "https://x.test/", "interval_seconds": 10}, ["body"]),
    ],
)
async def test_create_with_an_invalid_body_returns_422_validation_error(
    client: httpx.AsyncClient, payload: dict[str, object], loc: list[str]
):
    response = await client.post(MONITORS, json=payload)

    body = assert_problem(response, 422, "validation_error")
    assert [issue["loc"] for issue in body["errors"]] == [loc]
    assert set(body["errors"][0]) == {"loc", "msg", "type"}


async def test_validation_errors_never_echo_the_submitted_input(client: httpx.AsyncClient):
    secret_url = "https://admin:hunter2@internal.test/health"

    response = await client.post(MONITORS, json={"name": "leak", "url": secret_url})

    assert_problem(response, 422, "validation_error")
    assert "hunter2" not in response.text


async def test_create_with_malformed_json_returns_422_validation_error(
    client: httpx.AsyncClient,
):
    response = await client.post(
        MONITORS, content=b"{not json", headers={"Content-Type": "application/json"}
    )

    assert_problem(response, 422, "validation_error")


# --- row 5: GET /monitors/{id} -------------------------------------------------------------


async def test_get_returns_the_monitor(client: httpx.AsyncClient):
    created = await create(client, "solo")

    response = await client.get(f"{MONITORS}/{created['id']}")

    assert response.status_code == 200
    assert response.json() == created


async def test_a_new_monitor_has_no_known_tls_certificate(client: httpx.AsyncClient):
    created = await create(client, "fresh")

    assert created["tls_expires_at"] is None
    assert created["tls_alert_level"] == "none"


async def test_get_and_list_return_the_tls_certificate_state(
    client: httpx.AsyncClient, session_factory: SessionFactory
):
    # #48: the probe pipeline writes these columns (§7.3); here they are set directly.
    created = await create(client, "secure")
    async with session_factory() as session, session.begin():
        monitor = await session.get(Monitor, uuid.UUID(str(created["id"])))
        assert monitor is not None
        monitor.tls_expires_at = FROZEN_START + timedelta(days=12)
        monitor.tls_alert_level = TlsAlertLevel.WARNING

    one = (await client.get(f"{MONITORS}/{created['id']}")).json()
    listed = (await client.get(MONITORS)).json()["items"]

    assert one["tls_expires_at"] == "2026-01-13T12:00:00Z"
    assert one["tls_alert_level"] == "warning"
    assert listed == [one]


@pytest.mark.parametrize(
    "field", [{"tls_expires_at": "2027-01-01T00:00:00Z"}, {"tls_alert_level": "none"}]
)
async def test_clients_cannot_write_the_tls_state(client: httpx.AsyncClient, field: dict[str, str]):
    created = await create(client, "readonly")

    posted = await client.post(
        MONITORS, json={"name": "other", "url": "https://other.example.test/"} | field
    )
    patched = await client.patch(f"{MONITORS}/{created['id']}", json=field)

    assert_problem(posted, 422, "validation_error")
    assert_problem(patched, 422, "validation_error")


async def test_get_an_unknown_monitor_returns_404_monitor_not_found(client: httpx.AsyncClient):
    response = await client.get(f"{MONITORS}/{MISSING_ID}")

    body = assert_problem(response, 404, "monitor_not_found")
    assert body["title"] == "Not Found"


async def test_get_with_a_malformed_id_returns_422(client: httpx.AsyncClient):
    response = await client.get(f"{MONITORS}/not-a-uuid")

    body = assert_problem(response, 422, "validation_error")
    assert body["errors"][0]["loc"] == ["path", "monitor_id"]


# --- row 6: PATCH /monitors/{id} -----------------------------------------------------------


async def test_patch_updates_only_the_given_fields(client: httpx.AsyncClient):
    created = await create(client, "patchy", interval_seconds=120)

    response = await client.patch(
        f"{MONITORS}/{created['id']}", json={"name": "patched", "keyword": "ok"}
    )

    assert response.status_code == 200
    body = response.json()
    assert (body["name"], body["keyword"], body["interval_seconds"]) == ("patched", "ok", 120)


async def test_patch_an_unknown_monitor_returns_404(client: httpx.AsyncClient):
    response = await client.patch(f"{MONITORS}/{MISSING_ID}", json={"enabled": False})

    assert_problem(response, 404, "monitor_not_found")


async def test_patch_to_a_taken_name_returns_409_monitor_name_taken(client: httpx.AsyncClient):
    await create(client, "first")
    second = await create(client, "second")

    response = await client.patch(f"{MONITORS}/{second['id']}", json={"name": "first"})

    assert_problem(response, 409, "monitor_name_taken")


async def test_patch_with_an_empty_body_returns_422_validation_error(client: httpx.AsyncClient):
    created = await create(client, "empty")

    response = await client.patch(f"{MONITORS}/{created['id']}", json={})

    body = assert_problem(response, 422, "validation_error")
    assert "errors" not in body  # a business rule, not a schema failure


async def test_patch_breaking_a_cross_field_rule_on_the_merged_state_returns_422(
    client: httpx.AsyncClient,
):
    created = await create(client, "merged", interval_seconds=60, timeout_seconds=10)

    response = await client.patch(f"{MONITORS}/{created['id']}", json={"timeout_seconds": 60})

    body = assert_problem(response, 422, "validation_error")
    assert "timeout_seconds must be lower than interval_seconds" in body["detail"]


@pytest.mark.parametrize("payload", [{"name": None}, {"interval_seconds": 5}, {"unknown": 1}])
async def test_patch_with_an_invalid_body_returns_422(
    client: httpx.AsyncClient, payload: dict[str, object]
):
    created = await create(client, "invalid")

    response = await client.patch(f"{MONITORS}/{created['id']}", json=payload)

    body = assert_problem(response, 422, "validation_error")
    assert body["errors"]


async def test_patch_from_the_dashboard_edit_modal_keeps_history_incidents_and_deliveries(
    client: httpx.AsyncClient, session_factory: SessionFactory
):
    # #54: the dashboard's Edit sends only the changed fields through this unchanged route.
    created = await create(client, "editable", keyword="ok", expected_status_codes=[200])
    monitor_id = uuid.UUID(str(created["id"]))
    incident = Incident(
        monitor_id=monitor_id,
        status=IncidentStatus.RESOLVED,
        title="editable is down: status_mismatch",
        opened_at=FROZEN_START - timedelta(hours=1),
        resolved_at=FROZEN_START - timedelta(minutes=30),
    )
    await seed(session_factory, run_at(monitor_id, FROZEN_START), incident)
    async with session_factory() as session, session.begin():
        session.add(
            AlertDelivery(
                event_type=AlertEvent.INCIDENT_RESOLVED,
                severity=Severity.INFO,
                title="editable recovered",
                monitor_id=monitor_id,
                monitor_name="editable",
                status=AlertDeliveryStatus.DELIVERED,
                attempts=1,
                created_at=FROZEN_START,
                completed_at=FROZEN_START,
            )
        )

    response = await client.patch(
        f"{MONITORS}/{monitor_id}",
        json={
            "url": "https://editable.example.test/v2/health",
            "interval_seconds": 30,
            "expected_status_codes": [200, 204],
            "keyword": None,
            "verify_tls": False,
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert (body["id"], body["name"]) == (str(monitor_id), "editable")
    assert (body["url"], body["interval_seconds"], body["expected_status_codes"]) == (
        "https://editable.example.test/v2/health",
        30,
        [200, 204],
    )
    assert (body["keyword"], body["verify_tls"]) == (None, False)
    runs = await client.get(f"{MONITORS}/{monitor_id}/probe-runs")
    incidents = await client.get("/api/v1/incidents", params={"monitor_id": str(monitor_id)})
    deliveries = await client.get("/api/v1/alerts/deliveries")
    assert runs.json()["total"] == 1
    assert [item["id"] for item in incidents.json()["items"]] == [str(incident.id)]
    assert [item["monitor_id"] for item in deliveries.json()["items"]] == [str(monitor_id)]


# --- row 7: DELETE /monitors/{id} ----------------------------------------------------------


async def test_delete_returns_204_with_an_empty_body_and_removes_the_monitor(
    client: httpx.AsyncClient,
):
    created = await create(client, "doomed")

    response = await client.delete(f"{MONITORS}/{created['id']}")

    assert response.status_code == 204
    assert response.content == b""
    assert_problem(await client.get(f"{MONITORS}/{created['id']}"), 404, "monitor_not_found")


async def test_delete_an_unknown_monitor_returns_404(client: httpx.AsyncClient):
    response = await client.delete(f"{MONITORS}/{MISSING_ID}")

    assert_problem(response, 404, "monitor_not_found")


# --- rows 8 and 9: pause / resume ----------------------------------------------------------


async def test_pause_and_resume_toggle_enabled_idempotently(client: httpx.AsyncClient):
    created = await create(client, "toggle")
    path = f"{MONITORS}/{created['id']}"

    paused = [await client.post(f"{path}/pause") for _ in range(2)]
    resumed = [await client.post(f"{path}/resume") for _ in range(2)]

    assert [r.status_code for r in paused + resumed] == [200, 200, 200, 200]
    assert [r.json()["enabled"] for r in paused + resumed] == [False, False, True, True]


@pytest.mark.parametrize("action", ["pause", "resume"])
async def test_pause_or_resume_an_unknown_monitor_returns_404(
    client: httpx.AsyncClient, action: str
):
    response = await client.post(f"{MONITORS}/{MISSING_ID}/{action}")

    assert_problem(response, 404, "monitor_not_found")


# --- shared seeding for rows 10-12 ---------------------------------------------------------


def probe_url(name: str) -> str:
    """The URL ``create`` gives the monitor called ``name``."""
    return f"https://{name}.example.test/health"


def run_at(
    monitor_id: uuid.UUID,
    started_at: datetime,
    *,
    outcome: ProbeOutcome = ProbeOutcome.SUCCESS,
    trigger: ProbeTrigger = ProbeTrigger.SCHEDULED,
    duration_ms: int = 100,
) -> ProbeRun:
    """A probe run of ``monitor_id`` that started at ``started_at``."""
    return ProbeRun(
        monitor_id=monitor_id,
        trigger=trigger,
        started_at=started_at,
        finished_at=started_at + timedelta(milliseconds=duration_ms),
        duration_ms=duration_ms,
        outcome=outcome,
        status_code=200 if outcome is ProbeOutcome.SUCCESS else 503,
    )


async def seed(session_factory: SessionFactory, *rows: ProbeRun | Incident) -> None:
    """Insert ``rows`` straight into the app's database."""
    async with session_factory() as session, session.begin():
        session.add_all(rows)


# --- row 10: POST /monitors/{id}/probe -----------------------------------------------------


async def test_manual_probe_returns_201_with_a_manual_run(
    client: httpx.AsyncClient, no_network: respx.MockRouter
):
    monitor = await create(client, "payments-api")
    route = no_network.get(probe_url("payments-api")).mock(return_value=httpx.Response(200))

    response = await client.post(f"{MONITORS}/{monitor['id']}/probe")

    assert response.status_code == 201, response.text
    body = response.json()
    assert body["trigger"] == "manual"
    assert body["outcome"] == "success"
    assert body["monitor_id"] == monitor["id"]
    assert body["status_code"] == 200
    assert route.call_count == 1


async def test_manual_probe_does_not_change_the_monitors_status(
    client: httpx.AsyncClient, no_network: respx.MockRouter
):
    monitor = await create(client, "payments-api")
    no_network.get(probe_url("payments-api")).mock(return_value=httpx.Response(503))

    probe = await client.post(f"{MONITORS}/{monitor['id']}/probe")
    after = await client.get(f"{MONITORS}/{monitor['id']}")

    assert probe.json()["outcome"] == "failure"
    assert after.json()["status"] == "unknown"
    assert after.json()["consecutive_failures"] == 0


async def test_manual_probe_is_allowed_while_paused(
    client: httpx.AsyncClient, no_network: respx.MockRouter
):
    monitor = await create(client, "payments-api", enabled=False)
    no_network.get(probe_url("payments-api")).mock(return_value=httpx.Response(200))

    response = await client.post(f"{MONITORS}/{monitor['id']}/probe")

    assert response.status_code == 201


async def test_immediate_repeat_manual_probe_returns_429_with_integer_retry_after(
    client: httpx.AsyncClient,
    no_network: respx.MockRouter,
    frozen_clock: FrozenClock,
    settings: Settings,
):
    monitor = await create(client, "payments-api")
    route = no_network.get(probe_url("payments-api")).mock(return_value=httpx.Response(200))
    await client.post(f"{MONITORS}/{monitor['id']}/probe")
    frozen_clock.advance(10.5)

    response = await client.post(f"{MONITORS}/{monitor['id']}/probe")

    assert_problem(response, 429, "manual_probe_cooldown")
    retry_after = response.headers["Retry-After"]
    assert retry_after.isdigit()
    # 30 s cooldown, 10.5 s elapsed: 19.5 s left, rounded up to whole seconds (§8.4).
    assert int(retry_after) == settings.manual_probe_cooldown_seconds - 10
    assert route.call_count == 1


async def test_manual_probe_is_allowed_again_once_the_cooldown_has_passed(
    client: httpx.AsyncClient,
    no_network: respx.MockRouter,
    frozen_clock: FrozenClock,
    settings: Settings,
):
    monitor = await create(client, "payments-api")
    no_network.get(probe_url("payments-api")).mock(return_value=httpx.Response(200))
    await client.post(f"{MONITORS}/{monitor['id']}/probe")
    frozen_clock.advance(settings.manual_probe_cooldown_seconds)

    response = await client.post(f"{MONITORS}/{monitor['id']}/probe")

    assert response.status_code == 201


async def test_manual_probe_of_an_unknown_monitor_returns_404(
    client: httpx.AsyncClient, no_network: respx.MockRouter
):
    response = await client.post(f"{MONITORS}/{MISSING_ID}/probe")

    assert_problem(response, 404, "monitor_not_found")


# --- row 11: GET /monitors/{id}/probe-runs -------------------------------------------------


@pytest.fixture
async def history(
    client: httpx.AsyncClient, session_factory: SessionFactory
) -> tuple[str, list[datetime]]:
    """A monitor with five runs a minute apart (newest at FROZEN_START) and another's run.

    Outcomes oldest → newest: success, timeout (manual), failure, success, failure.
    """
    monitor = await create(client, "payments-api")
    other = await create(client, "other")
    monitor_id = uuid.UUID(str(monitor["id"]))
    starts = [FROZEN_START - timedelta(minutes=m) for m in (4, 3, 2, 1, 0)]
    await seed(
        session_factory,
        run_at(monitor_id, starts[0]),
        run_at(monitor_id, starts[1], outcome=ProbeOutcome.TIMEOUT, trigger=ProbeTrigger.MANUAL),
        run_at(monitor_id, starts[2], outcome=ProbeOutcome.FAILURE),
        run_at(monitor_id, starts[3]),
        run_at(monitor_id, starts[4], outcome=ProbeOutcome.FAILURE),
        run_at(uuid.UUID(str(other["id"])), starts[4]),
    )
    return str(monitor["id"]), starts


def started(body: dict[str, Any]) -> list[datetime]:
    """The ``started_at`` of every run in a page body."""
    return [datetime.fromisoformat(item["started_at"]) for item in body["items"]]


async def test_probe_runs_are_newest_first_with_pagination_total(
    client: httpx.AsyncClient, history: tuple[str, list[datetime]]
):
    monitor_id, starts = history

    response = await client.get(
        f"{MONITORS}/{monitor_id}/probe-runs", params={"limit": 2, "offset": 1}
    )

    assert response.status_code == 200
    body = response.json()
    assert (body["total"], body["limit"], body["offset"]) == (5, 2, 1)
    assert started(body) == [starts[3], starts[2]]


async def test_probe_runs_since_is_inclusive_and_until_exclusive(
    client: httpx.AsyncClient, history: tuple[str, list[datetime]]
):
    monitor_id, starts = history

    response = await client.get(
        f"{MONITORS}/{monitor_id}/probe-runs",
        params={"since": starts[1].isoformat(), "until": starts[3].isoformat()},
    )

    body = response.json()
    assert body["total"] == 2
    assert started(body) == [starts[2], starts[1]]


async def test_probe_runs_filter_by_outcome(
    client: httpx.AsyncClient, history: tuple[str, list[datetime]]
):
    monitor_id, starts = history

    response = await client.get(
        f"{MONITORS}/{monitor_id}/probe-runs", params={"outcome": "failure"}
    )

    body = response.json()
    assert body["total"] == 2
    assert started(body) == [starts[4], starts[2]]
    assert {item["outcome"] for item in body["items"]} == {"failure"}


async def test_probe_runs_filter_by_trigger(
    client: httpx.AsyncClient, history: tuple[str, list[datetime]]
):
    monitor_id, starts = history

    manual = await client.get(f"{MONITORS}/{monitor_id}/probe-runs", params={"trigger": "manual"})
    scheduled = await client.get(
        f"{MONITORS}/{monitor_id}/probe-runs", params={"trigger": "scheduled"}
    )

    assert manual.json()["total"] == 1
    assert started(manual.json()) == [starts[1]]
    assert scheduled.json()["total"] == 4


async def test_probe_runs_combine_filters_and_total_counts_all_matches(
    client: httpx.AsyncClient, history: tuple[str, list[datetime]]
):
    monitor_id, starts = history

    response = await client.get(
        f"{MONITORS}/{monitor_id}/probe-runs",
        params={
            "since": starts[0].isoformat(),
            "outcome": "success",
            "trigger": "scheduled",
            "limit": 1,
        },
    )

    body = response.json()
    assert body["total"] == 2
    assert started(body) == [starts[3]]


async def test_probe_runs_of_an_unknown_monitor_return_404(client: httpx.AsyncClient):
    response = await client.get(f"{MONITORS}/{MISSING_ID}/probe-runs")

    assert_problem(response, 404, "monitor_not_found")


@pytest.mark.parametrize(
    ("params", "field"),
    [
        ({"outcome": "sideways"}, "outcome"),
        ({"trigger": "cron"}, "trigger"),
        ({"since": "yesterday"}, "since"),
        ({"until": "2026-01-01T00:00:00"}, "until"),  # naive: a timezone is required
        ({"limit": 0}, "limit"),
        ({"limit": 201}, "limit"),
        ({"offset": -1}, "offset"),
    ],
)
async def test_probe_runs_with_an_invalid_query_return_422(
    client: httpx.AsyncClient,
    history: tuple[str, list[datetime]],
    params: dict[str, object],
    field: str,
):
    monitor_id, _ = history

    response = await client.get(f"{MONITORS}/{monitor_id}/probe-runs", params=params)

    body = assert_problem(response, 422, "validation_error")
    [issue] = body["errors"]
    assert issue["loc"] == ["query", field]


async def test_probe_runs_with_since_after_until_return_422(
    client: httpx.AsyncClient, history: tuple[str, list[datetime]]
):
    monitor_id, starts = history

    response = await client.get(
        f"{MONITORS}/{monitor_id}/probe-runs",
        params={"since": starts[2].isoformat(), "until": starts[1].isoformat()},
    )

    assert_problem(response, 422, "validation_error")


# --- row 12: GET /monitors/{id}/uptime -----------------------------------------------------


async def test_uptime_defaults_to_the_24h_window(
    client: httpx.AsyncClient, session_factory: SessionFactory
):
    monitor = await create(client, "payments-api")
    monitor_id = uuid.UUID(str(monitor["id"]))
    await seed(
        session_factory,
        run_at(monitor_id, FROZEN_START - timedelta(hours=2), duration_ms=100),
        run_at(monitor_id, FROZEN_START - timedelta(hours=1), duration_ms=300),
        run_at(monitor_id, FROZEN_START, outcome=ProbeOutcome.FAILURE),
        run_at(monitor_id, FROZEN_START, trigger=ProbeTrigger.MANUAL),  # never counted
        run_at(monitor_id, FROZEN_START - timedelta(days=2)),  # outside the window
        Incident(
            monitor_id=monitor_id,
            title="payments-api is down: 503",
            status=IncidentStatus.RESOLVED,
            opened_at=FROZEN_START - timedelta(minutes=30),
            resolved_at=FROZEN_START - timedelta(minutes=20),
        ),
    )

    response = await client.get(f"{MONITORS}/{monitor['id']}/uptime")

    assert response.status_code == 200
    body = response.json()
    assert body["window"] == "24h"
    assert body["monitor_id"] == monitor["id"]
    assert datetime.fromisoformat(body["end"]) == FROZEN_START
    assert datetime.fromisoformat(body["start"]) == FROZEN_START - timedelta(hours=24)
    assert (body["total_probes"], body["successful_probes"]) == (3, 2)
    assert body["uptime_pct"] == 66.667
    assert body["latency_ms"] == {"p50": 100, "p95": 300, "p99": 300}
    assert (body["incident_count"], body["downtime_seconds"]) == (1, 600.0)


@pytest.mark.parametrize(("window", "hours"), [("1h", 1), ("24h", 24), ("7d", 168), ("30d", 720)])
async def test_uptime_accepts_every_window(client: httpx.AsyncClient, window: str, hours: int):
    monitor = await create(client, "payments-api")

    response = await client.get(f"{MONITORS}/{monitor['id']}/uptime", params={"window": window})

    assert response.status_code == 200
    body = response.json()
    assert body["window"] == window
    assert datetime.fromisoformat(body["start"]) == FROZEN_START - timedelta(hours=hours)
    assert (body["total_probes"], body["uptime_pct"], body["latency_ms"]) == (0, None, None)


@pytest.mark.slow  # Stores 259,200 real runs: the smallest honest proof of the cap end to end.
async def test_one_failure_in_259200_runs_is_never_100_percent(
    client: httpx.AsyncClient, session_factory: SessionFactory
):
    monitor = await create(client, "payments-api")
    monitor_id = uuid.UUID(str(monitor["id"]))
    total = 259_200  # 30 days of 10 s probes, squeezed into one day so every window sees them all
    rows = [
        {
            "monitor_id": monitor_id,
            "trigger": ProbeTrigger.SCHEDULED,
            "started_at": (at := FROZEN_START - timedelta(milliseconds=300 * (index + 1))),
            "finished_at": at,
            "duration_ms": 100,
            "outcome": ProbeOutcome.SUCCESS if index else ProbeOutcome.FAILURE,
            "attempts": 1,
        }
        for index in range(total)
    ]
    async with session_factory() as session, session.begin():
        await session.execute(insert(ProbeRun), rows)

    uptime = await client.get(f"{MONITORS}/{monitor['id']}/uptime", params={"window": "30d"})
    public = await client.get("/api/v1/public/status")

    body = uptime.json()
    assert (body["total_probes"], body["successful_probes"]) == (total, total - 1)
    assert body["uptime_pct"] == 99.999
    [item] = public.json()["monitors"]
    assert (item["uptime_24h"], item["uptime_7d"]) == (99.999, 99.999)


async def test_uptime_with_an_invalid_window_returns_422(client: httpx.AsyncClient):
    monitor = await create(client, "payments-api")

    response = await client.get(f"{MONITORS}/{monitor['id']}/uptime", params={"window": "2w"})

    body = assert_problem(response, 422, "validation_error")
    [issue] = body["errors"]
    assert issue["loc"] == ["query", "window"]


async def test_uptime_of_an_unknown_monitor_returns_404(client: httpx.AsyncClient):
    response = await client.get(f"{MONITORS}/{MISSING_ID}/uptime")

    assert_problem(response, 404, "monitor_not_found")
