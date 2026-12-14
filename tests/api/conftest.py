"""Fixtures for the API tests: an app per test, run through its lifespan, and an ASGI client."""

from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager

import httpx
import pytest
import respx
from fastapi import FastAPI
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncEngine
from tests.conftest import FrozenClock

from pulseops.api.app import create_app
from pulseops.core.config import Settings

TOKEN = "test-token-0123456789"
BASE_URL = "http://test"
PROBLEM_JSON = "application/problem+json"


def with_token(settings: Settings, token: str = TOKEN) -> Settings:
    """``settings`` with ``PULSEOPS_API_TOKEN`` set."""
    return settings.model_copy(update={"api_token": SecretStr(token)})


def bearer(token: str = TOKEN) -> dict[str, str]:
    """The ``Authorization`` header for ``token``."""
    return {"Authorization": f"Bearer {token}"}


@asynccontextmanager
async def running_client(
    app: FastAPI, *, raise_app_exceptions: bool = True
) -> AsyncIterator[httpx.AsyncClient]:
    """Run ``app``'s lifespan and yield an in-process client for it (no network)."""
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=raise_app_exceptions)
        async with httpx.AsyncClient(transport=transport, base_url=BASE_URL) as client:
            yield client


def assert_problem(response: httpx.Response, status: int, code: str) -> dict[str, object]:
    """Assert ``response`` is a §9.2 problem with ``status`` and ``code``; return its body."""
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == PROBLEM_JSON
    body = response.json()
    assert body["status"] == status
    assert body["code"] == code
    assert body["type"] == f"https://pulseops.dev/problems/{code}"
    assert body["request_id"] == response.headers["X-Request-ID"]
    assert body["instance"] == response.request.url.path
    return body


@pytest.fixture
def no_network() -> Iterator[respx.MockRouter]:
    """Fail any outbound HTTP request the app (or its embedded worker) might make."""
    with respx.mock(assert_all_mocked=True, assert_all_called=False) as mock:
        yield mock


@pytest.fixture
def app(settings: Settings, engine: AsyncEngine, frozen_clock: FrozenClock) -> FastAPI:
    """An app without a token on a database whose tables exist (created from the models)."""
    return create_app(settings, clock=frozen_clock)


@pytest.fixture
async def client(app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    """A client for ``app``, with the lifespan running."""
    async with running_client(app) as client:
        yield client
