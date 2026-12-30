"""Tests for bearer-token auth on ``/api/v1/*`` (ARCHITECTURE §10, §15): the 401 of rows 3-18 and 20-21."""

from collections.abc import AsyncIterator

import httpx
import pytest
from sqlalchemy.ext.asyncio import AsyncEngine
from tests.api.conftest import TOKEN, assert_problem, bearer, running_client, with_token

from pulseops.api.app import create_app
from pulseops.core.config import Settings

SOME_ID = "00000000-0000-4000-8000-000000000000"

# Every authenticated route of rows 3-18 and 20-21 (§10).
API_ROUTES = [
    ("GET", "/api/v1/monitors"),
    ("POST", "/api/v1/monitors"),
    ("GET", f"/api/v1/monitors/{SOME_ID}"),
    ("PATCH", f"/api/v1/monitors/{SOME_ID}"),
    ("DELETE", f"/api/v1/monitors/{SOME_ID}"),
    ("POST", f"/api/v1/monitors/{SOME_ID}/pause"),
    ("POST", f"/api/v1/monitors/{SOME_ID}/resume"),
    ("POST", f"/api/v1/monitors/{SOME_ID}/probe"),
    ("GET", f"/api/v1/monitors/{SOME_ID}/probe-runs"),
    ("GET", f"/api/v1/monitors/{SOME_ID}/uptime"),
    ("GET", "/api/v1/incidents"),
    ("GET", f"/api/v1/incidents/{SOME_ID}"),
    ("POST", f"/api/v1/incidents/{SOME_ID}/acknowledge"),
    ("POST", "/api/v1/audit-reports"),
    ("GET", "/api/v1/audit-reports"),
    ("GET", f"/api/v1/audit-reports/{SOME_ID}"),
    ("GET", "/api/v1/alerts/deliveries"),
    ("GET", "/api/v1/alerts/status"),
    ("POST", "/api/v1/alerts/test"),
]


@pytest.fixture
async def secured(settings: Settings, engine: AsyncEngine) -> AsyncIterator[httpx.AsyncClient]:
    """A client for an app with ``PULSEOPS_API_TOKEN`` set."""
    async with running_client(create_app(with_token(settings))) as client:
        yield client


@pytest.mark.parametrize(("method", "path"), API_ROUTES)
async def test_a_missing_token_gives_401_unauthorized(
    secured: httpx.AsyncClient, method: str, path: str
):
    response = await secured.request(method, path, json={})

    body = assert_problem(response, 401, "unauthorized")
    assert body["title"] == "Unauthorized"
    assert response.headers["WWW-Authenticate"] == "Bearer"


@pytest.mark.parametrize(("method", "path"), API_ROUTES)
async def test_a_wrong_token_gives_401_unauthorized(
    secured: httpx.AsyncClient, method: str, path: str
):
    response = await secured.request(method, path, json={}, headers=bearer("wrong-token"))

    assert_problem(response, 401, "unauthorized")


@pytest.mark.parametrize(
    "authorization",
    [
        f"Basic {TOKEN}",  # wrong scheme
        "Bearer",  # no credentials
        f"Bearer {TOKEN}x",  # prefix of the real token matches, the whole does not
        "Bearer " + "é" * 4,  # non-ASCII: must be 401, never a TypeError (500)
    ],
)
async def test_malformed_or_non_matching_authorization_gives_401(
    secured: httpx.AsyncClient, authorization: str
):
    response = await secured.get(
        "/api/v1/monitors", headers={"Authorization": authorization.encode("latin-1")}
    )

    assert_problem(response, 401, "unauthorized")


async def test_the_right_token_is_accepted_case_insensitively_on_the_scheme(
    secured: httpx.AsyncClient,
):
    response = await secured.get("/api/v1/monitors", headers={"Authorization": f"bearer {TOKEN}"})

    assert response.status_code == 200
    assert response.json()["items"] == []


async def test_health_routes_stay_open_with_a_token_configured(secured: httpx.AsyncClient):
    healthz = await secured.get("/healthz")
    readyz = await secured.get("/readyz")

    assert healthz.status_code == 200
    assert readyz.status_code == 503  # not migrated, but not 401: the route is open
    assert readyz.json()["code"] == "migrations_pending"


async def test_without_a_token_configured_the_api_routes_are_open(client: httpx.AsyncClient):
    response = await client.get("/api/v1/monitors")

    assert response.status_code == 200


async def test_a_bearer_header_is_ignored_when_no_token_is_configured(client: httpx.AsyncClient):
    response = await client.get("/api/v1/monitors", headers=bearer("anything"))

    assert response.status_code == 200
