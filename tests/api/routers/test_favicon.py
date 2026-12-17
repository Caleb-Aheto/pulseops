"""The favicon, ``GET /favicon.svg`` (ARCHITECTURE §10, §10.2, §10.3, #52)."""

import re

import httpx
from fastapi import FastAPI

from pulseops.api.routers import dashboard, favicon, status_page


async def test_the_favicon_is_a_cacheable_svg(client: httpx.AsyncClient):
    response = await client.get("/favicon.svg")

    assert response.status_code == 200
    assert response.headers["content-type"] == "image/svg+xml"
    assert response.headers["cache-control"] == "public, max-age=86400"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["content-security-policy"] == "default-src 'none'"
    assert response.content == favicon.FAVICON


def test_the_favicon_is_the_header_pulse_mark_and_inert():
    svg = favicon.FAVICON.decode("utf-8")

    assert svg.startswith('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"')
    assert "<title>PulseOps</title>" in svg
    # The header logo's polyline (M2 12h4l2.5-6 4.5 12 2.5-6H22) scaled 1.1x into a 32px tile.
    assert 'd="M5 16h4.4l2.75-6.6 4.95 13.2 2.75-6.6H27"' in svg
    # Fixed colours and nothing that loads or runs: safe as an image and when opened directly.
    for absent in ("<script", "<style", "style=", "url(", "href", "<image", "<foreignObject"):
        assert absent not in svg, absent
    assert re.findall(r'rx="(\d+(?:\.\d+)?)"', svg) == ["6", "5.5"]


def test_both_pages_link_the_favicon_relative_to_the_page():
    link = '<link rel="icon" type="image/svg+xml" href="favicon.svg">'

    assert dashboard.render_dashboard("n").count(link) == 1
    assert status_page.render_status_page("n").count(link) == 1


def test_the_favicon_is_an_asset_outside_the_openapi_contract(app: FastAPI):
    assert "/favicon.svg" not in app.openapi()["paths"]
    # img-src 'self' already lets both pages load it: the CSP is unchanged.
    assert "img-src 'self' data:" in dashboard.content_security_policy("n")
