"""The public status page, ``GET /status`` (ARCHITECTURE §10 row 22, §10.3, ADR-14).

One self-contained HTML page (inline CSS and vanilla JS, no build step, no third-party asset)
with the dashboard's design, CSP and security headers. It holds no data and handles no token:
its script reads ``api/v1/public/status`` anonymously every 30 s.
"""

import secrets
from importlib.resources import files
from typing import Final

from fastapi import APIRouter
from fastapi.responses import HTMLResponse

from pulseops.api.routers.dashboard import NONCE_BYTES, NONCE_PLACEHOLDER, security_headers

router = APIRouter(tags=["status"])

STATUS_PATH: Final = "/status"

# Read once at import: a small packaged file, never read inside a coroutine.
TEMPLATE: Final = (
    files("pulseops.api").joinpath("static", "status.html").read_text(encoding="utf-8")
)


def render_status_page(nonce: str) -> str:
    """The status page HTML with ``nonce`` on its inline ``<script>`` and ``<style>``."""
    return TEMPLATE.replace(NONCE_PLACEHOLDER, nonce)


@router.get(
    STATUS_PATH,
    response_class=HTMLResponse,
    responses={
        200: {"description": "The public status page (HTML, no data)."},
        404: {"description": "The public status page is disabled."},
    },
)
async def status_page() -> HTMLResponse:
    """Serve the public status page; unauthenticated, read-only, same CSP as the dashboard."""
    nonce = secrets.token_urlsafe(NONCE_BYTES)
    return HTMLResponse(render_status_page(nonce), headers=security_headers(nonce))
