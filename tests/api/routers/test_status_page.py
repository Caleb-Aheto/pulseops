"""Tests for the public status page shell, ``GET /status`` (ARCHITECTURE §10 row 22, §10.3, #52).

Like the dashboard tests, these check what the server controls: the route, its headers and
nonce, and the safety, privacy and API contract of the shipped markup and script.
"""

import re
from typing import Final

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncEngine
from tests.api.conftest import running_client, with_token
from tests.api.routers.test_dashboard import (
    CSP_NONCE,
    HTTP_METHODS,
    LOCAL_STORAGE_CALL,
    PageInspector,
    assert_page_basics,
    color_tokens,
    inspect,
    stylesheet as dashboard_stylesheet,
)
from tests.conftest import FrozenClock

from pulseops.api.app import create_app
from pulseops.api.routers import dashboard, status_page
from pulseops.core.config import Settings
from pulseops.domain.stats import uptime_pct

API_CALL: Final = re.compile(r'\bapi\(\s*"([A-Z]+)"\s*,\s*"([^"]+)"')
STYLE_BLOCK: Final = re.compile(r"<style[^>]*>(.*?)</style>", re.DOTALL)


@pytest.fixture
def page() -> PageInspector:
    """The rendered status page (a fixed nonce; the template is the shipped file)."""
    return inspect(status_page.render_status_page("test-nonce"))


def stylesheet() -> str:
    """The status page's one inline stylesheet."""
    match = STYLE_BLOCK.search(status_page.render_status_page("n"))
    assert match is not None
    return match.group(1)


async def test_the_status_page_returns_the_html_shell(client: httpx.AsyncClient):
    response = await client.get("/status")

    assert response.status_code == 200
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    assert response.text.startswith("<!DOCTYPE html>")
    assert "<title>PulseOps · Status</title>" in response.text
    assert "__CSP_NONCE__" not in response.text
    parsed = inspect(response.text)
    assert {
        "overall",
        "overall-title",
        "last-updated",
        "theme-toggle",
        "card-services",
        "card-up",
        "card-down",
        "card-incidents",
        "services-table",
        "incidents-table",
    } <= parsed.ids


async def test_the_status_page_is_open_and_holds_no_token_or_data(
    settings: Settings, engine: AsyncEngine, frozen_clock: FrozenClock
):
    app = create_app(with_token(settings, "super-secret-status-token"), clock=frozen_clock)

    async with running_client(app) as client:
        response = await client.get("/status")

    assert response.status_code == 200
    assert "super-secret-status-token" not in response.text
    assert "set-cookie" not in response.headers


async def test_the_status_page_sends_the_dashboard_security_headers(client: httpx.AsyncClient):
    response = await client.get("/status", headers={"X-Request-ID": "status-1"})

    nonce = CSP_NONCE.search(response.headers["content-security-policy"])
    assert nonce is not None
    assert response.headers["content-security-policy"] == dashboard.content_security_policy(
        nonce.group(1)
    )
    for name, value in dashboard.security_headers(nonce.group(1)).items():
        assert response.headers[name] == value
    assert response.headers["x-request-id"] == "status-1"


async def test_each_status_response_gets_a_fresh_nonce_on_its_script_and_style(
    client: httpx.AsyncClient,
):
    nonces = []
    for _ in range(2):
        response = await client.get("/status")
        match = CSP_NONCE.search(response.headers["content-security-policy"])
        assert match is not None
        inline = [attrs for tag, attrs in inspect(response.text).tags if tag in {"script", "style"}]
        assert len(inline) == 2
        assert all(attrs.get("nonce") == match.group(1) for attrs in inline)
        nonces.append(match.group(1))
    assert nonces[0] != nonces[1]


def test_the_status_page_loads_nothing_but_its_favicon(page: PageInspector):
    for tag, attrs in page.tags:
        assert "src" not in attrs, (tag, attrs)
        assert tag != "link" or attrs == {
            "rel": "icon",
            "type": "image/svg+xml",
            "href": "favicon.svg",
        }, attrs
        assert tag not in {"iframe", "object", "embed", "base", "form"}
        assert tag != "a" or attrs["href"] == "#main"  # the skip link
        assert not (attrs.get("href") or "").startswith(("http:", "https:", "//")), attrs
    rendered = status_page.render_status_page("n")
    assert "@import" not in rendered
    assert "url(" not in rendered


def test_the_status_page_has_no_inline_handlers_or_style_attributes(page: PageInspector):
    for tag, attrs in page.tags:
        assert not any(name.startswith("on") for name in attrs), (tag, attrs)
        assert "style" not in attrs, (tag, attrs)


@pytest.mark.parametrize(
    "sink",
    [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        'setTimeout("',
        'setInterval("',
        'setAttribute("style"',
        "cssText",
    ],
)
def test_the_status_script_never_turns_strings_into_markup_or_code(page: PageInspector, sink: str):
    assert sink not in page.script


def test_api_values_reach_the_dom_as_text_only(page: PageInspector):
    script = page.script

    assert 'if (name === "text") node.textContent = String(value);' in script
    assert 'el("div", { class: "m-name", translate: "no", text: monitor.name })' in script
    assert 'el("div", { class: "m-name", text: incident.monitor_name })' in script
    assert 'el("td", { text: incident.title })' in script


def test_the_status_page_keeps_only_the_theme_and_never_a_token(page: PageInspector):
    script = page.script

    assert set(LOCAL_STORAGE_CALL.findall(script)) == {
        ("getItem", "THEME_KEY"),
        ("setItem", "THEME_KEY, theme"),
    }
    assert script.count("localStorage.") == 2
    assert 'const THEME_KEY = "pulseops.theme";' in script
    set_theme = script.split("function setTheme(theme) {", 1)[1].split("\n  }\n", 1)[0]
    assert set_theme.index("if (!THEMES.includes(theme)) return;") < set_theme.index(
        "localStorage.setItem(THEME_KEY, theme);"
    )
    for absent in ("sessionStorage", "Authorization", "Bearer", "apiToken", "document.cookie"):
        assert absent not in script, absent
    assert 'credentials: "omit"' in script


def test_the_status_page_calls_only_the_public_route(app: FastAPI, page: PageInspector):
    served = {
        (method.upper(), path)
        for path, operations in app.openapi()["paths"].items()
        for method in operations
        if method in HTTP_METHODS
    }
    called = {(method, f"/{path}") for method, path in API_CALL.findall(page.script)}

    assert called == {("GET", "/api/v1/public/status")}
    assert called <= served
    # One definition plus one literal call site.
    assert len(re.findall(r"\bapi\(", page.script)) == 2


def test_the_status_page_refreshes_every_thirty_seconds_while_visible(page: PageInspector):
    script = page.script

    assert "const REFRESH_MS = 30000;" in script
    assert "setInterval(() => { if (!document.hidden) load(); }, REFRESH_MS);" in script
    assert 'document.addEventListener("visibilitychange"' in script
    # A failed refresh keeps the last good view and says so.
    assert "if (!state.loaded) showUnavailable(" in script
    assert "Update failed · retrying in" in script


def test_the_status_page_names_every_overall_state(page: PageInspector):
    script = page.script

    assert 'operational: "All systems operational",' in script
    assert 'degraded: "Degraded service",' in script
    assert 'major_outage: "Major outage",' in script
    css = stylesheet()
    for state in ("operational", "degraded", "major_outage", "unavailable"):
        assert f'.overall[data-state="{state}"]' in css


def test_the_status_page_follows_the_precision_telemetry_design():
    css = stylesheet()

    assert "999px" not in css
    assert "radial-gradient" not in css
    assert "box-shadow: 0 0" not in css  # no glows
    assert sorted(float(px) for px in re.findall(r"--radius[\w-]*:\s*(\d+(?:\.\d+)?)px", css)) == [
        3.0,
        4.0,
        6.0,
    ]
    for value in re.findall(r"border-radius:\s*([^;}]+)", css):
        if value.startswith("var(--radius"):
            continue
        assert float(value.removesuffix("px")) <= 6, value
    for selector in (
        ".overall h2::before",
        ".card .label::before",
        ".badge::before",
        "section.panel h2::before",
        ".updated::before",
    ):
        rule = css.split(selector + " {", 1)[1].split("}", 1)[0]
        assert "width: 6px; height: 6px;" in rule, selector
        assert "border-radius" not in rule, selector
    assert "@keyframes shimmer" in css
    for keyframes in ("beacon", "ring", "pulse"):
        assert f"@keyframes {keyframes}" not in css
    assert ":root {\n  color-scheme: dark light;" in css
    assert ':root[data-theme="light"] { color-scheme: light; }' in css


def test_the_status_header_uses_the_bold_wordmark_and_the_theme_toggle(page: PageInspector):
    rendered = status_page.render_status_page("n")
    css = stylesheet()

    assert '<h1 class="brand" translate="no">PulseOps</h1>' in rendered
    brand = css.split(".brand {", 1)[1].split("}", 1)[0]
    assert "font-size: 19px; font-weight: 700;" in brand
    assert "letter-spacing: -0.02em;" in brand
    [toggle] = [attrs for _, attrs in page.tags if attrs.get("id") == "theme-toggle"]
    assert toggle["type"] == "button"
    assert (
        '$("theme-toggle").addEventListener("click", () => '
        'setTheme(currentTheme() === "dark" ? "light" : "dark"));'
    ) in page.script


def test_the_status_page_stacks_its_tables_on_narrow_screens(page: PageInspector):
    css = stylesheet()
    rendered = status_page.render_status_page("n")

    assert "@media (max-width: 1100px) {" in css
    phone = css.split("@media (max-width: 768px) {", 1)[1].split("\n}\n", 1)[0]
    assert ".stack > table > thead {" in phone
    assert "content: attr(data-label);" in phone
    assert (
        "grid-template-columns: repeat(2, minmax(0, 1fr))"
        in css.split("@media (max-width: 560px) {", 1)[1]
    )
    for table in ("services", "incidents"):
        assert f'<div class="table-wrap stack">\n      <table id="{table}-table">' in rendered
        assert f'labelCells($("{table}-table"));' in page.script
    assert "cell.dataset.label = labels[index];" in page.script


def test_an_unavailable_status_never_reads_as_no_incidents(page: PageInspector):
    script = page.script
    unavailable = script.split("function showUnavailable(message) {", 1)[1].split("\n  }\n", 1)[0]

    assert 'for (const id of ["services-empty", "incidents-empty"]) {' in unavailable
    assert '$(id).textContent = "Unknown · the status could not be loaded";' in unavailable
    # The next good load restores the ordinary empty lines.
    assert '$("services-empty").textContent = "No services listed";' in script
    assert '$("incidents-empty").textContent = "No open incidents";' in script


def test_the_operational_caption_needs_a_successful_latest_check(page: PageInspector):
    script = page.script
    rendered = status_page.render_status_page("n")
    caption = script.split("function upCaption(up, failed) {", 1)[1].split("\n  }\n", 1)[0]

    # Nothing is claimed before data is loaded.
    assert "last check ok</div>" not in rendered
    assert caption.index("if (failed) return") < caption.index('"last check ok"')
    assert 'monitor.checks[monitor.checks.length - 1].status !== "up"' in script
    assert "upCaption(up, failed)" in script


def test_public_uptime_below_one_hundred_percent_never_reads_as_one_hundred(page: PageInspector):
    assert "(value < 100 ? Math.min(value, 99.99) : 100).toFixed(2)" in page.script
    # The page has no probe counts, so it relies on the API keeping any failure below 100, and
    # clamps before two decimals can undo that: the same arithmetic, with the script's own limit.
    [limit] = re.findall(r"Math\.min\(value, ([\d.]+)\)", page.script)
    for probes in (60_480, 259_200):  # 7 and 30 days at the shortest interval, 10 s
        pct = uptime_pct(probes - 1, probes)
        assert pct is not None
        assert pct < 100
        assert f"{min(pct, float(limit)):.2f}" == "99.99"


# --- Freshness: a dead worker or a late check never looks healthy (§8.7) -----------------------


def _body(script: str, signature: str) -> str:
    return script.split(signature, 1)[1].split("\n  }\n", 1)[0]


def test_the_banner_explains_an_unknown_status_and_is_never_green_for_it(page: PageInspector):
    css = stylesheet()
    view = _body(page.script, "function overallView(data) {")

    for title in (
        "No services monitored",
        "Status unknown: checks have stopped",
        "Some checks are delayed",
        "Waiting for the first checks",
    ):
        assert f'"{title}"' in view
    assert "unknown" not in _body(page.script, "const OVERALL = {").split("};")[0]
    assert '.overall[data-state="unknown"] { --ind: var(--neutral-solid); }' in css
    assert '.overall[data-state="stale"]' in css


def test_outdated_services_leave_the_operational_count_and_the_captions_say_so(
    page: PageInspector,
):
    script = page.script
    outdated = _body(script, "function isOutdated(monitor, data) {")

    # The server's booleans decide; the visitor's clock does not.
    assert 'return monitor.status === "up" && (data.stale || monitor.overdue);' in outdated
    assert (
        '`${counts.outdated}${counts.up ? " more:" : ""} no recent data` : upCaption(up, failed)'
    ) in script
    assert "`${counts.unknown} awaiting a check`" in script
    assert 'const watched = data.stale ? "not being checked" : "monitored";' in script
    assert '["NO RECENT DATA", "neutral"]' in script
    assert "Date.now()" not in _body(script, "function showUpdated(data) {")


def test_a_known_outage_keeps_its_title_and_adds_that_checks_have_stopped(page: PageInspector):
    script = page.script

    assert "if (data.status in OVERALL) return [data.status, OVERALL[data.status]];" in script
    assert 'if (data.stale && counts.down) detail += " · checks have stopped";' in script


def test_the_page_drops_its_last_view_after_90_s_without_an_answer(page: PageInspector):
    script = page.script
    expire = _body(script, "function expire() {")
    load = _body(script, "async function loadOnce() {")

    assert "const EXPIRE_MS = 90000;" in script
    # Re-armed only by an answer, so a hanging or failing request cannot keep the view alive.
    success, failure = load.split("} catch (error) {", 1)
    assert success.index("clearTimeout(state.expiry);") < success.index(
        "state.expiry = setTimeout(expire, EXPIRE_MS);"
    )
    assert "expiry" not in failure
    assert "state.loaded = false;" in expire
    assert "showUnavailable(" in expire


def test_the_status_page_shares_the_dashboards_tokens():
    ours = color_tokens(stylesheet())
    theirs = color_tokens(dashboard_stylesheet())

    shared = ours.keys() & theirs.keys()
    assert {"--bg", "--panel", "--control", "--ink-3", "--good", "--warning"} <= shared
    assert {name: ours[name] for name in shared} == {name: theirs[name] for name in shared}


def test_the_status_page_has_the_page_basics(page: PageInspector):
    css = stylesheet()

    assert_page_basics(page, css, color_tokens(css))


def test_the_status_heartbeat_shows_failures_by_shape_and_works_from_the_keyboard(
    page: PageInspector,
):
    css = stylesheet()
    strip = _body(page.script, "function heartbeat(monitor, outdated) {")
    keys = _body(page.script, "function beatKey(event) {")

    failed = css.split('\n.tick[data-status="down"] {', 1)[1].split("}", 1)[0]
    assert "height: 22px;" in failed
    assert "linear-gradient(" in failed
    # Old successes turn grey; nothing is dimmed below its contrast.
    assert '.heartbeat[data-stale] .tick[data-status="up"]' in css
    assert "opacity: 0.45" not in css
    assert 'tabindex: "0", role: "slider"' in strip
    for key in ("ArrowLeft", "ArrowRight", "Home", "End", "Escape"):
        assert key in keys
    # A refresh rebuilds the rows without dropping the reader's place.
    assert "restoreBeat(beat);" in page.script


def test_the_status_page_uses_the_dashboards_units_and_captions(page: PageInspector):
    script = page.script

    assert 'const NBSP = "\\u00a0";' in script
    assert 'const EMPTY = "—";' in script
    assert ".toFixed(2)}%`" in script
    assert '"\u2013"' not in script
    assert 'counts.down === 1 ? "service failing" : "services failing"' in script
