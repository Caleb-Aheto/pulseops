"""Tests for the monitor routes, ARCHITECTURE §10 rows 3-9: each success and each listed error.

The 401 column of every row is covered in ``tests/api/test_deps.py``.
"""

import uuid

import httpx
import pytest
from tests.api.conftest import assert_problem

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
