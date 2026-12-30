# /// script
# requires-python = ">=3.12"
# dependencies = ["playwright==1.66.1"]
# ///
"""Open /dashboard and /status of a running PulseOps in headless Chromium (CI job `browser`).

Every page is loaded in both themes at a desktop and a phone width, and must show its expected
headlines with no console or page error, no sideways scroll and no clipped KPI card. The server
must be seeded as the job in ci.yml does: one monitor that is up, and tests/fixtures/logs/app.jsonl
audited.

Playwright lives in this file's own environment (PEP 723, locked in browser_smoke.py.lock), never in
pyproject.toml. After changing its version: `uv lock --script .github/scripts/browser_smoke.py`.
"""

import argparse
import logging
import sys
from itertools import product
from typing import Final, Literal

from playwright.sync_api import Browser, ConsoleMessage, Error, expect, sync_playwright

type Theme = Literal["light", "dark"]

THEMES: Final[tuple[Theme, ...]] = ("light", "dark")
WIDTHS: Final = (1280, 375)
HEADLINE_TIMEOUT_MS: Final = 10_000

# What each page must say, by CSS selector, once its first load has answered.
HEADLINES: Final[dict[str, dict[str, str]]] = {
    "dashboard": {
        '#card-readiness [data-field="value"]': "Ready",
        '#card-readiness [data-field="sub"]': "worker active",
        '#card-up [data-field="value"]': "1",
        '#card-audit [data-field="value"]': "CRITICAL",
    },
    "status": {
        "#overall-title": "All systems operational",
        '#card-up [data-field="value"]': "1",
    },
}

SIDEWAYS_SCROLL: Final = (
    "document.documentElement.scrollWidth - document.documentElement.clientWidth"
)
# The card, not its value: a value too long for its cell widens its grid track and spills out.
CLIPPED_CARDS: Final = """
    [...document.querySelectorAll(".card")]
      .filter((card) => card.scrollWidth > card.clientWidth)
      .map((card) => card.id)
"""
# Light and dark differ in the canvas, so its brightness tells which theme was really drawn.
CANVAS_THEME: Final = """
    getComputedStyle(document.body).backgroundColor.match(/\\d+/g).slice(0, 3)
      .reduce((sum, channel) => sum + Number(channel), 0) > 382 ? "light" : "dark"
"""

logger = logging.getLogger("browser_smoke")


def check(browser: Browser, base_url: str, path: str, theme: Theme, width: int) -> list[str]:
    """Load one page in a fresh profile and return what is wrong with it."""
    problems: list[str] = []

    def on_console(message: ConsoleMessage) -> None:
        # Content-Security-Policy violations and failed requests are console errors too.
        if message.type == "error":
            problems.append(f"console error: {message.text}")

    context = browser.new_context(color_scheme=theme, viewport={"width": width, "height": 900})
    try:
        page = context.new_page()
        page.on("console", on_console)
        page.on("pageerror", lambda error: problems.append(f"page error: {error}"))
        page.goto(f"{base_url}/{path}")
        for selector, text in HEADLINES[path].items():
            try:
                expect(page.locator(selector)).to_have_text(text, timeout=HEADLINE_TIMEOUT_MS)
            except AssertionError:
                shown = page.locator(selector).all_text_contents()
                problems.append(f"{selector} shows {shown}, not {text!r}")
        if (drawn := page.evaluate(CANVAS_THEME)) != theme:
            problems.append(f"drawn in the {drawn} theme")
        if (overflow := page.evaluate(SIDEWAYS_SCROLL)) > 0:
            problems.append(f"the page scrolls sideways by {overflow}px")
        if clipped := page.evaluate(CLIPPED_CARDS):
            problems.append(f"KPI cards with clipped content: {', '.join(clipped)}")
    except Error as error:
        problems.append(f"browser error: {error.message}")
    finally:
        context.close()
    return problems


def main() -> int:
    """Check every page, theme and width; return the process exit code."""
    parser = argparse.ArgumentParser(description="Browser smoke test of a running PulseOps.")
    parser.add_argument("base_url", help="such as http://127.0.0.1:8000")
    parser.add_argument("--channel", help="use an installed browser instead: chrome or msedge")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)

    failed = False
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=args.channel)
        for path, theme, width in product(HEADLINES, THEMES, WIDTHS):
            problems = check(browser, args.base_url.rstrip("/"), path, theme, width)
            failed = failed or bool(problems)
            logger.info("%s /%s %s %dpx", "FAIL" if problems else "ok  ", path, theme, width)
            for problem in problems:
                logger.info("       %s", problem)
        browser.close()
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
