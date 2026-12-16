"""The built-in web dashboard shell (ARCHITECTURE §10 row 19, §15, ADR-10).

``GET /dashboard`` serves one self-contained HTML page (inline CSS and vanilla JS, no build
step, no third-party assets). The page holds no data: its script calls the ``/api/v1``
routes from the browser with the operator's bearer token, so the route itself is open like
``/healthz`` and ``/docs`` while ``/api/v1/*`` keeps its auth.
"""

import html
import secrets
from importlib.resources import files
from typing import Final

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

from pulseops import __version__

router = APIRouter(tags=["dashboard"])

DASHBOARD_PATH: Final = "/dashboard"
NONCE_PLACEHOLDER: Final = "__CSP_NONCE__"
VERSION_PLACEHOLDER: Final = "__PULSEOPS_VERSION__"
# 16 random bytes, as the CSP spec recommends for a nonce (at least 128 bits).
NONCE_BYTES: Final = 16

# Read once at import: a small packaged file, never read inside a coroutine.
TEMPLATE: Final = (
    files("pulseops.api")
    .joinpath("static", "dashboard.html")
    .read_text(encoding="utf-8")
    .replace(VERSION_PLACEHOLDER, html.escape(__version__))
)


def content_security_policy(nonce: str) -> str:
    """The page's CSP: nothing loads except its own nonce-tagged script and style (§15)."""
    return "; ".join(
        (
            "default-src 'none'",
            f"script-src 'nonce-{nonce}'",
            f"style-src 'nonce-{nonce}'",
            "connect-src 'self'",
            "img-src 'self' data:",
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'none'",
        )
    )


def security_headers(nonce: str) -> dict[str, str]:
    """Headers that keep the page unframed, unsniffed, uncached and free of referrers."""
    return {
        "Content-Security-Policy": content_security_policy(nonce),
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    }


def render_dashboard(nonce: str) -> str:
    """The dashboard HTML with ``nonce`` on its inline ``<script>`` and ``<style>``."""
    return TEMPLATE.replace(NONCE_PLACEHOLDER, nonce)


@router.get(
    DASHBOARD_PATH,
    response_class=HTMLResponse,
    responses={200: {"description": "The dashboard page (HTML, no data)."}},
)
async def dashboard() -> HTMLResponse:
    """Serve the web dashboard; unauthenticated, its script sends the bearer token (row 19)."""
    nonce = secrets.token_urlsafe(NONCE_BYTES)
    return HTMLResponse(render_dashboard(nonce), headers=security_headers(nonce))
