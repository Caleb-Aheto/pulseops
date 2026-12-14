"""Tests for the problem+json exception handlers (ARCHITECTURE §9.1, §9.2).

Routes that raise are added to a real app; none of them needs the database, so the lifespan
is not run.
"""

import logging
import uuid
from collections.abc import AsyncIterator

import httpx
import pytest
from fastapi import FastAPI
from tests.api.conftest import BASE_URL, assert_problem

from pulseops.api.app import create_app
from pulseops.core.config import Settings
from pulseops.core.errors import (
    AuditRejectedError,
    AuthenticationError,
    ConfigurationError,
    ConflictError,
    DatabaseUnavailableError,
    DomainValidationError,
    NotFoundError,
    PayloadTooLargeError,
    PulseOpsError,
    RateLimitedError,
)

REPORT_ID = uuid.UUID("11111111-1111-4111-8111-111111111111")

# §9.1, one instance of every subclass and the (status, code) it must produce.
DOMAIN_ERRORS: list[tuple[PulseOpsError, int, str]] = [
    (ConfigurationError(), 500, "configuration_error"),
    (AuthenticationError(), 401, "unauthorized"),
    (NotFoundError("incident"), 404, "incident_not_found"),
    (ConflictError("incident_resolved"), 409, "incident_resolved"),
    (DomainValidationError(), 422, "validation_error"),
    (RateLimitedError(retry_after=17), 429, "manual_probe_cooldown"),
    (PayloadTooLargeError(), 413, "payload_too_large"),
    (AuditRejectedError(REPORT_ID), 422, "audit_rejected"),
    (DatabaseUnavailableError(), 503, "database_unavailable"),
]


class BoomError(RuntimeError):
    """An unexpected error with a message that must never reach the client."""


@pytest.fixture
def raising_app(settings: Settings) -> FastAPI:
    """The real app plus ``/raise/{index}`` (a domain error) and ``/crash`` (unexpected)."""
    app = create_app(settings)

    async def raise_domain_error(index: int) -> None:
        raise DOMAIN_ERRORS[index][0]

    async def crash() -> None:
        raise BoomError("secret internals at /srv/app.py line 42")

    app.add_api_route("/raise/{index}", raise_domain_error)
    app.add_api_route("/crash", crash)
    return app


@pytest.fixture
async def raw_client(raising_app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    """A client that receives the 500 response instead of re-raising the app's exception."""
    transport = httpx.ASGITransport(app=raising_app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url=BASE_URL) as client:
        yield client


@pytest.mark.parametrize(
    ("index", "status", "code"),
    [(index, status, code) for index, (_, status, code) in enumerate(DOMAIN_ERRORS)],
    ids=[type(error).__name__ for error, _, _ in DOMAIN_ERRORS],
)
async def test_every_pulseops_error_maps_to_its_status_and_code(
    raw_client: httpx.AsyncClient, index: int, status: int, code: str
):
    response = await raw_client.get(f"/raise/{index}")

    body = assert_problem(response, status, code)
    assert body["detail"] == DOMAIN_ERRORS[index][0].detail
    assert body["instance"] == f"/raise/{index}"


async def test_rate_limited_sets_retry_after(raw_client: httpx.AsyncClient):
    index = next(i for i, (e, _, _) in enumerate(DOMAIN_ERRORS) if isinstance(e, RateLimitedError))

    response = await raw_client.get(f"/raise/{index}")

    assert response.headers["Retry-After"] == "17"


async def test_audit_rejected_adds_the_report_id(raw_client: httpx.AsyncClient):
    index = next(
        i for i, (e, _, _) in enumerate(DOMAIN_ERRORS) if isinstance(e, AuditRejectedError)
    )

    response = await raw_client.get(f"/raise/{index}")

    assert response.json()["report_id"] == str(REPORT_ID)


async def test_an_unhandled_exception_returns_a_generic_500_without_the_traceback(
    raw_client: httpx.AsyncClient, caplog: pytest.LogCaptureFixture
):
    caplog.set_level(logging.ERROR, logger="pulseops.api.errors")

    response = await raw_client.get("/crash", headers={"X-Request-ID": "trace-500"})

    body = assert_problem(response, 500, "internal_error")
    assert body["detail"] == "An internal error occurred."
    assert body["request_id"] == "trace-500"
    assert response.headers["X-Request-ID"] == "trace-500"
    for leak in ("secret internals", "Traceback", "BoomError", "app.py"):
        assert leak not in response.text
    [record] = [r for r in caplog.records if getattr(r, "event", None) == "api.internal_error"]
    assert record.exc_info is not None
    assert record.pulseops_fields["request_id"] == "trace-500"
    assert record.pulseops_fields["error_class"] == "BoomError"


async def test_an_unhandled_exception_gets_a_generated_request_id(raw_client: httpx.AsyncClient):
    response = await raw_client.get("/crash")

    body = assert_problem(response, 500, "internal_error")
    assert len(body["request_id"]) == 32
