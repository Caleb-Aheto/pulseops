"""Tests for ``X-Request-ID`` propagation (ARCHITECTURE §9.2)."""

import re

import httpx
import pytest
from fastapi import Request
from fastapi.responses import PlainTextResponse
from tests.api.conftest import BASE_URL, assert_problem

from pulseops.api.middleware import (
    REQUEST_ID_STATE,
    RequestIdMiddleware,
    accepted_request_id,
    new_request_id,
    request_id_of,
)

HEX_ID = re.compile(r"[0-9a-f]{32}")


def test_new_request_ids_are_unique_hex_tokens():
    first, second = new_request_id(), new_request_id()

    assert HEX_ID.fullmatch(first)
    assert first != second


@pytest.mark.parametrize(
    "supplied", ["01JF3Z8Q4M6T2C9V7K5R1N0B8D", "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d", "x.y:z_1"]
)
def test_a_safe_supplied_id_is_accepted(supplied: str):
    assert accepted_request_id(supplied) == supplied


@pytest.mark.parametrize(
    "supplied", [None, "", "x" * 129, "has space", "new\nline", 'quote"', "ünïcode"]
)
def test_a_missing_or_unsafe_supplied_id_is_replaced(supplied: str | None):
    replaced = accepted_request_id(supplied)

    assert HEX_ID.fullmatch(replaced)


async def test_a_supplied_request_id_is_echoed(client: httpx.AsyncClient):
    response = await client.get("/healthz", headers={"X-Request-ID": "caller-42"})

    assert response.headers["X-Request-ID"] == "caller-42"


async def test_a_request_id_is_generated_when_none_is_supplied(client: httpx.AsyncClient):
    first = await client.get("/healthz")
    second = await client.get("/healthz")

    assert HEX_ID.fullmatch(first.headers["X-Request-ID"])
    assert first.headers["X-Request-ID"] != second.headers["X-Request-ID"]


async def test_an_unsafe_supplied_request_id_is_not_echoed(client: httpx.AsyncClient):
    response = await client.get("/healthz", headers={"X-Request-ID": "evil value"})

    assert HEX_ID.fullmatch(response.headers["X-Request-ID"])


async def test_error_bodies_carry_the_same_request_id_as_the_header(client: httpx.AsyncClient):
    response = await client.get(
        "/api/v1/monitors", params={"limit": 0}, headers={"X-Request-ID": "err-7"}
    )

    body = assert_problem(response, 422, "validation_error")
    assert body["request_id"] == "err-7"


async def test_the_middleware_replaces_a_header_the_app_already_set():
    async def app(scope: dict, receive: object, send: object) -> None:
        request = Request(scope)
        response = PlainTextResponse(
            str(request_id_of(request)), headers={"X-Request-ID": "from-the-app"}
        )
        await response(scope, receive, send)

    transport = httpx.ASGITransport(app=RequestIdMiddleware(app))
    async with httpx.AsyncClient(transport=transport, base_url=BASE_URL) as client:
        response = await client.get("/", headers={"X-Request-ID": "outer"})

    assert response.headers.get_list("X-Request-ID") == ["outer"]
    assert response.text == "outer"  # the inner app sees the id on `request.state`


async def test_non_http_scopes_pass_through_untouched():
    seen: list[dict] = []

    async def app(scope: dict, receive: object, send: object) -> None:
        seen.append(scope)

    await RequestIdMiddleware(app)({"type": "lifespan"}, None, None)

    assert seen == [{"type": "lifespan"}]
    assert REQUEST_ID_STATE not in seen[0].get("state", {})


def test_request_id_of_is_none_outside_the_middleware():
    assert request_id_of(Request({"type": "http", "headers": []})) is None
