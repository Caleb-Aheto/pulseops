"""The PulseOps favicon, ``GET /favicon.svg`` (ARCHITECTURE §10, §10.2, §10.3).

A static SVG of the header's pulse mark, read once at import. It is an asset, not part of the
API contract, so it stays out of the OpenAPI document. Fixed colours with no ``<style>``,
script or external reference, so it renders the same in light and dark browser chrome.
"""

from importlib.resources import files
from typing import Final

from fastapi import APIRouter, Response

router = APIRouter()

FAVICON_PATH: Final = "/favicon.svg"
SVG_MEDIA_TYPE: Final = "image/svg+xml"
# A day: the mark changes only with a release.
CACHE_SECONDS: Final = 86_400

# Read once at import: a small packaged file, never read inside a coroutine.
FAVICON: Final = files("pulseops.api").joinpath("static", "favicon.svg").read_bytes()

FAVICON_HEADERS: Final = {
    "Cache-Control": f"public, max-age={CACHE_SECONDS}",
    "X-Content-Type-Options": "nosniff",
    # Opened on its own, the SVG may load and run nothing.
    "Content-Security-Policy": "default-src 'none'",
}


@router.get(FAVICON_PATH, include_in_schema=False)
async def favicon() -> Response:
    """Serve the favicon both pages link to with ``<link rel="icon" type="image/svg+xml">``."""
    return Response(FAVICON, media_type=SVG_MEDIA_TYPE, headers=FAVICON_HEADERS)
