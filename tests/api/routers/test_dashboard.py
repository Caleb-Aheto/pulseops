"""Tests for the web dashboard shell, ``GET /dashboard`` (ARCHITECTURE §10 row 19, §15, #38-#48).

The page is static HTML with an inline script; these tests check what the server controls:
the route, its auth stance, its security headers and nonce, and the safety and API contract
of the shipped markup and script.
"""

import inspect as source_inspect
import re
from html.parser import HTMLParser
from typing import Final

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncEngine
from tests.api.conftest import assert_problem, bearer, running_client, with_token
from tests.conftest import FrozenClock

from pulseops import __version__
from pulseops.api.app import create_app
from pulseops.api.routers import dashboard
from pulseops.api.routers.health import ReadinessRead
from pulseops.audit import rules
from pulseops.core.config import Settings
from pulseops.domain.enums import AuditStatus, Severity, UptimeWindow
from pulseops.domain.stats import uptime_pct
from pulseops.domain.tls_policy import CRITICAL_WITHIN, WARNING_WITHIN
from pulseops.schemas.monitors import MonitorCreate, MonitorRead, MonitorUpdate
from pulseops.schemas.overview import OverviewRun, OverviewUptime

HTTP_METHODS: Final = frozenset({"get", "put", "post", "patch", "delete", "head", "options"})
# One `api("METHOD", "path/template", ...)` call site in the dashboard script.
API_CALL: Final = re.compile(r'\bapi\(\s*"([A-Z]+)"\s*,\s*"([^"]+)"')
CSP_NONCE: Final = re.compile(r"script-src 'nonce-([A-Za-z0-9_-]+)'")
# Panels and controls the issue requires, by element id.
REQUIRED_IDS: Final = (
    "token-form",
    "token-input",
    "connect-button",
    "disconnect-button",
    "remember-token",
    "connection-status",
    "auto-refresh",
    "refresh-button",
    "card-readiness",
    "card-total",
    "card-up",
    "card-down",
    "card-paused",
    "card-incidents",
    "card-audit",
    "monitors-table",
    "add-monitor-button",
    "monitor-form",
    "incidents-table",
    "audits-table",
    "audit-form",
    # #44: window switcher, p99 column, modal, audit filters, drop zone, toasts, tooltip.
    "window-switcher",
    "uptime-heading",
    "p50-heading",
    "p95-heading",
    "p99-heading",
    "monitor-dialog",
    "severity-filter",
    "audit-dropzone",
    "toasts",
    "tooltip",
    # #46: header theme switch.
    "theme-toggle",
    # #48: TLS certificate expiry column.
    "tls-heading",
    # #50: alert delivery log and the test alert.
    "alerts-panel",
    "alerts-count",
    "alerts-table",
    "alerts-empty",
    "test-alert-button",
    # #54: the monitor modal's edit mode.
    "monitor-dialog-title",
    "monitor-dialog-note",
    "monitor-presets",
    "monitor-submit-button",
    # Connection menu, row menu, confirmation dialog and the incident list's coverage line.
    "connection-toggle",
    "connection-menu",
    "row-menu",
    "confirm-dialog",
    "incidents-coverage",
)


class PageInspector(HTMLParser):
    """Collects the tags, attributes and inline script text of a page."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.form_fields: dict[str, set[str]] = {}
        self.scripts: list[str] = []
        self._in_script = False
        self._form: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        self.tags.append((tag, attributes))
        self._in_script = tag == "script"
        if tag == "form":
            self._form = attributes.get("id") or ""
            self.form_fields.setdefault(self._form, set())
        elif tag in {"input", "select", "textarea"} and self._form is not None:
            name = attributes.get("name")
            if name:
                self.form_fields[self._form].add(name)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._in_script = False
        elif tag == "form":
            self._form = None

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self.scripts.append(data)

    @property
    def ids(self) -> set[str]:
        return {attrs["id"] for _, attrs in self.tags if attrs.get("id")}

    @property
    def script(self) -> str:
        return "".join(self.scripts)


def inspect(page: str) -> PageInspector:
    """Parse ``page`` and return what it contains."""
    inspector = PageInspector()
    inspector.feed(page)
    inspector.close()
    return inspector


@pytest.fixture
def page() -> PageInspector:
    """The rendered dashboard (a fixed nonce; the template is the shipped file)."""
    return inspect(dashboard.render_dashboard("test-nonce"))


async def test_dashboard_returns_the_html_shell(client: httpx.AsyncClient):
    response = await client.get("/dashboard")

    assert response.status_code == 200
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    assert response.text.startswith("<!DOCTYPE html>")
    parsed = inspect(response.text)
    assert set(REQUIRED_IDS) <= parsed.ids, sorted(set(REQUIRED_IDS) - parsed.ids)
    # #52: the header carries the wordmark only; the version subtitle is gone.
    assert f"v{__version__} dashboard" not in response.text
    assert "__PULSEOPS_VERSION__" not in response.text
    assert "__CSP_NONCE__" not in response.text


async def test_dashboard_is_open_while_api_routes_keep_their_bearer_auth(
    settings: Settings, engine: AsyncEngine, frozen_clock: FrozenClock
):
    app = create_app(with_token(settings), clock=frozen_clock)

    async with running_client(app) as client:
        page = await client.get("/dashboard")
        without_token = await client.get("/api/v1/monitors")
        with_valid_token = await client.get("/api/v1/monitors", headers=bearer())

    assert page.status_code == 200
    assert page.headers["content-type"].startswith("text/html")
    assert_problem(without_token, 401, "unauthorized")
    assert with_valid_token.status_code == 200


async def test_dashboard_holds_no_data_and_no_token(
    settings: Settings, engine: AsyncEngine, frozen_clock: FrozenClock
):
    app = create_app(with_token(settings, "super-secret-dashboard-token"), clock=frozen_clock)

    async with running_client(app) as client:
        response = await client.get("/dashboard")

    assert "super-secret-dashboard-token" not in response.text
    assert "set-cookie" not in response.headers


async def test_dashboard_sets_the_security_headers(client: httpx.AsyncClient):
    response = await client.get("/dashboard", headers={"X-Request-ID": "dash-1"})

    nonce = CSP_NONCE.search(response.headers["content-security-policy"])
    assert nonce is not None
    directives = dict(
        directive.split(" ", 1)
        for directive in response.headers["content-security-policy"].split("; ")
    )
    assert directives == {
        "default-src": "'none'",
        "script-src": f"'nonce-{nonce.group(1)}'",
        "style-src": f"'nonce-{nonce.group(1)}'",
        "connect-src": "'self'",
        "img-src": "'self' data:",
        "base-uri": "'none'",
        "form-action": "'none'",
        "frame-ancestors": "'none'",
    }
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-request-id"] == "dash-1"


async def test_each_response_gets_a_fresh_nonce_on_every_script_and_style(
    client: httpx.AsyncClient,
):
    first = await client.get("/dashboard")
    second = await client.get("/dashboard")

    nonces = []
    for response in (first, second):
        match = CSP_NONCE.search(response.headers["content-security-policy"])
        assert match is not None
        nonce = match.group(1)
        inline = [attrs for tag, attrs in inspect(response.text).tags if tag in {"script", "style"}]
        assert len(inline) == 2
        assert all(attrs.get("nonce") == nonce for attrs in inline)
        assert len(nonce) >= 22  # at least 128 bits, base64url
        nonces.append(nonce)
    assert nonces[0] != nonces[1]


def test_the_page_loads_no_external_resource(page: PageInspector):
    for tag, attrs in page.tags:
        assert "src" not in attrs, (tag, attrs)
        # #52: the one <link> is the same-origin SVG favicon (img-src 'self').
        assert tag != "link" or attrs == {
            "rel": "icon",
            "type": "image/svg+xml",
            "href": "favicon.svg",
        }, attrs
        assert tag not in {"iframe", "object", "embed", "base"}
        assert not (attrs.get("href") or "").startswith(("http:", "https:", "//")), attrs
    rendered = dashboard.render_dashboard("n")
    assert "@import" not in rendered
    assert "url(" not in rendered


def test_the_page_has_no_inline_event_handlers_or_style_attributes(page: PageInspector):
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
    ],
)
def test_the_script_never_turns_strings_into_markup_or_code(page: PageInspector, sink: str):
    assert sink not in page.script


def test_the_token_lives_in_session_storage_and_is_sent_as_a_bearer_header(page: PageInspector):
    script = page.script

    assert "sessionStorage.setItem(TOKEN_KEY, token)" in script
    assert 'headers.Authorization = "Bearer " + token' in script
    # Only `/api/v1/*` calls carry the token (not `/readyz`), and never as a cookie.
    assert 'template.startsWith("api/v1/")' in script
    assert "document.cookie" not in script


# One `localStorage` access in the dashboard script, e.g. `localStorage.getItem(TOKEN_KEY)`.
LOCAL_STORAGE_CALL: Final = re.compile(r"localStorage\.(\w+)\(([^)]*)\)")


def test_local_storage_holds_only_the_opted_in_token_and_the_theme(page: PageInspector):
    script = page.script

    calls = LOCAL_STORAGE_CALL.findall(script)
    # Every access names the token key or the theme key: nothing else is ever kept across
    # browser restarts.
    assert set(calls) == {
        ("getItem", "TOKEN_KEY"),
        ("removeItem", "TOKEN_KEY"),
        ("setItem", "TOKEN_KEY, token"),
        ("getItem", "THEME_KEY"),
        ("setItem", "THEME_KEY, theme"),
    }
    assert script.count("localStorage.") == len(calls)  # no access the regex missed
    assert 'const TOKEN_KEY = "pulseops.apiToken";' in script
    assert 'const THEME_KEY = "pulseops.theme";' in script
    # The token is written to localStorage only on the "remember" branch, and to
    # sessionStorage otherwise.
    assert "if (remember) localStorage.setItem(TOKEN_KEY, token);" in script
    assert "else sessionStorage.setItem(TOKEN_KEY, token);" in script
    assert script.count("localStorage.setItem(") == 2
    assert script.count("localStorage.setItem(TOKEN_KEY, token)") == 1
    assert script.count("localStorage.setItem(THEME_KEY, theme)") == 1
    # The theme is stored only as one of the two known values, checked first.
    set_theme = script.split("function setTheme(theme) {", 1)[1].split("\n  }\n", 1)[0]
    assert set_theme.index("if (!THEMES.includes(theme)) return;") < set_theme.index(
        "localStorage.setItem(THEME_KEY, theme);"
    )
    assert 'const THEMES = ["dark", "light"];' in script
    # Disconnect forgets the token in both stores.
    assert (
        "sessionStorage.removeItem(TOKEN_KEY);\n    localStorage.removeItem(TOKEN_KEY);" in script
    )
    assert "forgetToken();" in script.split("function disconnect()", 1)[1].split("}", 1)[0]


def test_the_remember_checkbox_is_labelled_and_outside_the_form_data(page: PageInspector):
    [(_, checkbox)] = [
        (tag, attrs) for tag, attrs in page.tags if attrs.get("id") == "remember-token"
    ]

    assert checkbox["type"] == "checkbox"
    assert "name" not in checkbox  # never submitted, never stored as a form value
    assert "checked" not in checkbox  # remembering is opt-in
    assert "Remember token on this device" in dashboard.render_dashboard("n")


def test_delete_asks_for_confirmation_before_calling_the_api(page: PageInspector):
    script = page.script
    body = function_body(script, "async function deleteMonitor(monitor) {")

    # The page's own dialog, never the browser's: it names the monitor and what is lost.
    assert "window.confirm" not in script
    asked = body.index("const confirmed = await askConfirmation({")
    refused = body.index("if (!confirmed) return undefined;")
    assert asked < refused < body.index('api("DELETE", "api/v1/monitors/{monitor_id}"')
    assert "title: `Delete ${monitor.name}?`" in body
    assert "Its check history and incidents are deleted too. This cannot be undone." in body
    assert 'accept: "Delete monitor"' in body


def test_the_heartbeat_reads_the_overview_and_only_open_drawers_read_probe_runs(
    page: PageInspector,
):
    script = page.script
    load = function_body(script, "async function loadData() {")

    assert "const HEARTBEAT_TICKS = 30;" in script
    assert "const RECENT_CHECKS = 10;" in script
    # One overview feeds every row; a refresh asks for full runs only where a drawer is open.
    assert "state.recentRuns.get(monitor.id)" in function_body(
        script, "function heartbeat(monitor) {"
    )
    assert "[...state.checksOpen].map(async (id) => [id, await loadProbeRuns(id)])" in load
    assert "monitors.map((monitor) => loadProbeRuns" not in script
    assert "/uptime" not in script
    assert re.findall(r"\bloadProbeRuns\((\w+)\)", script) == ["monitorId", "id", "monitorId"]
    assert (
        'api("GET", "api/v1/monitors/{monitor_id}/probe-runs", {\n'
        "        params: { monitor_id: monitorId }, query: { limit: HEARTBEAT_TICKS },"
    ) in script
    assert script.count('"api/v1/monitors/{monitor_id}/probe-runs"') == 1
    # The drawer charts the 30 and lists the newest ten.
    assert "data.items.slice(0, HEARTBEAT_TICKS)" in script
    assert "const recent = data.items.slice(0, RECENT_CHECKS);" in script
    assert 'checksToggle.setAttribute("aria-expanded", String(checksOpen));' in script


def test_the_heartbeat_bar_draws_one_tick_per_check_with_a_tooltip(page: PageInspector):
    script = page.script
    body = script.split("function heartbeat(monitor) {", 1)[1].split("\n  }\n", 1)[0]

    # Missing checks pad the left, so the newest run is always the right-most tick.
    assert "for (let index = runs.length; index < HEARTBEAT_TICKS; index += 1)" in body
    assert '"data-outcome": run.outcome' in body
    assert '"aria-label"' in body
    # The tooltip names the time, the HTTP status and the latency, as text.
    tip = script.split("function showRunTip(run, x, y) {", 1)[1].split("\n  }\n", 1)[0]
    assert '["HTTP status", run.status_code ?? ' in tip
    assert '["Latency", millis(run.duration_ms)]' in tip
    assert "formatTime(run.started_at)" in tip
    assert 'el("dd", { text: value })' in script


def test_the_latency_chart_is_inline_svg_and_css_without_markup_strings(page: PageInspector):
    script = page.script
    rendered = dashboard.render_dashboard("n")

    assert "document.createElementNS(SVG_NS, tag)" in script
    assert 'svg("path", { class: "stroke", d: ' in script
    assert "<canvas" not in rendered
    # Gradient area: a CSS linear-gradient clipped to the series, set through the CSSOM.
    assert "area.style.clipPath = `polygon(" in script
    assert "node.style.setProperty(name, value)" in script
    assert 'setAttribute("style"' not in script
    assert "cssText" not in script
    # Pills use the API's nearest-rank percentile rule (§8.5).
    assert "sorted[Math.max(1, Math.ceil((p / 100) * sorted.length)) - 1]" in script
    assert '["p50", "p95", "p99"]' in script
    # Hover and keyboard inspection.
    assert 'plot.addEventListener("pointermove"' in script
    assert 'chart.addEventListener("keydown"' in script


def test_the_script_auto_refreshes_every_ten_seconds(page: PageInspector):
    assert "const REFRESH_MS = 10000;" in page.script
    assert "setInterval(" in page.script


def api_calls(script: str) -> set[tuple[str, str]]:
    """``(METHOD, /path)`` for every ``api(...)`` call site in the dashboard script."""
    return {(method, f"/{path}") for method, path in API_CALL.findall(script)}


def test_every_api_call_site_uses_literal_method_and_path(page: PageInspector):
    call_sites = len(re.findall(r"\bapi\(", page.script))

    # One definition, `async function api(method, template, options)`; the rest are calls.
    assert call_sites - 1 == len(API_CALL.findall(page.script))


def test_every_route_the_dashboard_calls_is_in_the_openapi_contract(
    app: FastAPI, page: PageInspector
):
    served = {
        (method.upper(), path)
        for path, operations in app.openapi()["paths"].items()
        for method in operations
        if method in HTTP_METHODS
    }

    called = api_calls(page.script)

    assert called - served == set(), "the dashboard calls routes the API does not serve"
    # The overview replaced the monitor list and one uptime request per monitor (ADR-17).
    assert ("GET", "/api/v1/monitors") not in called
    assert ("GET", "/api/v1/monitors/{monitor_id}/uptime") not in called
    assert called >= {
        ("GET", "/readyz"),
        ("GET", "/api/v1/overview"),
        ("POST", "/api/v1/monitors"),
        ("GET", "/api/v1/monitors/{monitor_id}/probe-runs"),
        ("DELETE", "/api/v1/monitors/{monitor_id}"),
        ("PATCH", "/api/v1/monitors/{monitor_id}"),
        ("POST", "/api/v1/monitors/{monitor_id}/probe"),
        ("POST", "/api/v1/monitors/{monitor_id}/pause"),
        ("POST", "/api/v1/monitors/{monitor_id}/resume"),
        ("GET", "/api/v1/incidents"),
        ("POST", "/api/v1/incidents/{incident_id}/acknowledge"),
        ("GET", "/api/v1/audit-reports"),
        ("GET", "/api/v1/audit-reports/{report_id}"),
        ("POST", "/api/v1/audit-reports"),
        ("GET", "/api/v1/alerts/deliveries"),
        ("GET", "/api/v1/alerts/status"),
        ("POST", "/api/v1/alerts/test"),
    }


def test_the_upload_form_posts_the_documented_multipart_fields(page: PageInspector):
    assert page.form_fields["audit-form"] == {"file", "log_format", "monitor_id"}


def test_the_token_form_has_only_the_token_field(page: PageInspector):
    assert page.form_fields["token-form"] == {"token"}
    assert ("input", "password") in {
        (tag, attrs.get("type")) for tag, attrs in page.tags if attrs.get("id") == "token-input"
    }


def test_the_monitor_form_fields_are_monitor_create_fields(page: PageInspector):
    assert page.form_fields["monitor-form"] <= set(MonitorCreate.model_fields)
    # #54: the same form edits a monitor, so every field is also a MonitorUpdate field.
    assert page.form_fields["monitor-form"] <= set(MonitorUpdate.model_fields)
    assert page.form_fields["monitor-form"] == {
        "name",
        "url",
        "method",
        "interval_seconds",
        "timeout_seconds",
        "expected_status_codes",
        "keyword",
        "verify_tls",
        "follow_redirects",
        "failure_threshold",
        "recovery_threshold",
        "reopen_cooldown_seconds",
    }


def test_render_dashboard_sets_the_nonce_on_both_inline_blocks():
    rendered = dashboard.render_dashboard("abc123")

    assert rendered.count('nonce="abc123"') == 2
    assert dashboard.NONCE_PLACEHOLDER not in rendered


def test_content_security_policy_names_the_nonce_for_script_and_style_only():
    policy = dashboard.content_security_policy("xyz")

    assert "script-src 'nonce-xyz'" in policy
    assert "style-src 'nonce-xyz'" in policy
    assert "unsafe-inline" not in policy
    assert "unsafe-eval" not in policy


def test_the_window_switcher_offers_every_uptime_window_and_defaults_to_24h(page: PageInspector):
    buttons = [
        (attrs["data-window"], attrs["aria-pressed"])
        for tag, attrs in page.tags
        if tag == "button" and attrs.get("data-window")
    ]
    script = page.script

    assert [window for window, _ in buttons] == [window.value for window in UptimeWindow]
    assert [window for window, pressed in buttons if pressed == "true"] == ["24h"]
    assert 'const WINDOWS = ["1h", "24h", "7d", "30d"];' in script
    assert 'const DEFAULT_WINDOW = "24h";' in script
    assert "query: { window: windowName, limit: PAGE_LIMIT, offset }" in script
    # The choice is kept per tab, never in localStorage.
    assert "sessionStorage.setItem(WINDOW_KEY, windowName);" in script
    # The heading names the window of the figures shown, not one that is still loading.
    assert '$("uptime-heading").textContent = `Uptime ${shown}`;' in script


def test_the_monitors_table_shows_p50_p95_and_p99(page: PageInspector):
    headings = {attrs["id"] for _, attrs in page.tags if attrs.get("id", "").endswith("-heading")}

    assert {"p50-heading", "p95-heading", "p99-heading"} <= headings
    for percentile in ("p50", "p95", "p99"):
        assert f'latencyCell("{percentile}", latency && latency.{percentile})' in page.script
    # Ten columns since #48 added TLS between p99 and Last check.
    assert "const MONITOR_COLUMNS = 10;" in page.script


def test_the_token_bar_collapses_to_a_connected_pill_once_a_token_is_saved(page: PageInspector):
    script = page.script
    rendered = dashboard.render_dashboard("n")
    [disconnect] = [attrs for _, attrs in page.tags if attrs.get("id") == "disconnect-button"]

    # An API that needs no token has nothing to connect with either.
    assert (
        'form.dataset.collapsed = String(state.connection === "open" || '
        '(hasToken && state.connection !== "unauthorized"));'
    ) in script
    assert '$("disconnect-button").hidden = !hasToken;' in script
    assert 'form.token[data-collapsed="true"] .token-entry { display: none; }' in rendered
    assert "hidden" in disconnect
    # The placeholder fits: a wider input and a shorter placeholder than #38's.
    assert 'placeholder="Paste PULSEOPS_API_TOKEN"' in rendered
    assert '.token-entry input[type="password"] { width: 268px;' in rendered


def test_add_monitor_opens_a_modal_with_three_presets(page: PageInspector):
    rendered = dashboard.render_dashboard("n")
    script = page.script
    presets = [
        attrs["data-preset"]
        for tag, attrs in page.tags
        if tag == "button" and "data-preset" in attrs
    ]
    filled = re.search(r"for \(const name of (\[[^\]]+\])\) \{\n\s+field\(form, name\)", script)

    assert (
        rendered.index("<dialog")
        < rendered.index('id="monitor-form"')
        < rendered.index("</dialog>")
    )
    assert presets == ["healthz", "web", "rest"]
    for label in (">Healthz<", ">Web Page<", ">REST API<"):
        assert label in rendered
    assert "dialog.showModal();" in script
    assert "backdrop-filter: blur(8px)" in rendered
    # Presets only fill MonitorCreate fields.
    assert filled is not None
    assert set(re.findall(r'"(\w+)"', filled.group(1))) <= set(MonitorCreate.model_fields)


def test_the_audit_panel_has_severity_pills_rule_badges_and_a_drop_zone(page: PageInspector):
    rendered = dashboard.render_dashboard("n")
    script = page.script
    pills = [
        attrs["data-severity"]
        for tag, attrs in page.tags
        if tag == "button" and "data-severity" in attrs
    ]
    rule_ids = set(re.findall(r'rule_id="(AUD\d{3})"', source_inspect.getsource(rules)))

    assert pills == ["all", "critical", "warning", "info"]
    assert set(pills) - {"all"} <= {severity.value for severity in Severity}
    assert "report.max_severity === state.severity" in script
    # Every rule the engine can emit has its own badge colour.
    assert rule_ids == {f"AUD00{n}" for n in range(1, 8)}
    for rule_id in rule_ids:
        assert f'.rule[data-rule="{rule_id}"]' in rendered
    assert '"data-rule": finding.rule_id, text: finding.rule_id' in script
    # The drop zone wraps the form's real file input and accepts one dropped file.
    zone = rendered.split('<label class="dropzone" id="audit-dropzone">', 1)[1].split(
        "</label>", 1
    )[0]
    assert '<input type="file" name="file" id="audit-file" required>' in zone
    assert 'zone.addEventListener("drop"' in script
    assert "transfer.items.add(dropped[0]);" in script


def test_notices_are_bottom_right_toasts_not_a_banner(page: PageInspector):
    rendered = dashboard.render_dashboard("n")
    script = page.script
    [region] = [attrs for _, attrs in page.tags if attrs.get("id") == "toasts"]

    assert "notice" not in page.ids
    assert region["aria-live"] == "polite"
    assert ".toasts { position: fixed; right: 20px; bottom: 20px;" in rendered
    # Toasts dismiss themselves unless sticky (the 401 prompt), and one key is one toast.
    assert "entry.timer = setTimeout(() => dismiss(key), life);" in script
    assert '{ key: "auth", sticky: true }' in script
    assert "while (toasts.size > MAX_TOASTS)" in script


def test_motion_skeletons_and_numerals_follow_the_design_system():
    rendered = dashboard.render_dashboard("n")

    assert "--ease: cubic-bezier(0.16, 1, 0.3, 1);" in rendered
    for keyframes in ("shimmer", "spin", "toast-in", "toast-out", "modal-in"):
        assert f"@keyframes {keyframes} " in rendered
    # #46: status indicators are static squares; nothing pulses, rings or glows.
    for keyframes in ("beacon", "ring"):
        assert f"@keyframes {keyframes} " not in rendered
    assert "data-live]::before" not in rendered
    assert '.card[data-kind="status"]' in rendered
    assert "font-variant-numeric: tabular-nums" in rendered
    assert "function showSkeletons()" in rendered
    # Every animation stops for users who ask for reduced motion.
    reduced = rendered.split("@media (prefers-reduced-motion: reduce) {", 1)[1].split("\n}\n", 1)[0]
    assert "animation-iteration-count: 1 !important;" in reduced
    assert "transition-duration: 0.001ms !important;" in reduced


# --- #46: precision telemetry look, theme switch, header and empty-state cleanup -----------

STYLE_BLOCK: Final = re.compile(r"<style[^>]*>(.*?)</style>", re.DOTALL)
CSS_RADIUS: Final = re.compile(r"border-radius:\s*([^;}]+)")
# Each `--radius*` token the stylesheet defines, e.g. `--radius-sm: 4px`.
RADIUS_TOKEN: Final = re.compile(r"--radius[\w-]*:\s*(\d+(?:\.\d+)?)px")


def stylesheet() -> str:
    """The page's one inline stylesheet."""
    match = STYLE_BLOCK.search(dashboard.render_dashboard("n"))
    assert match is not None
    return match.group(1)


def test_geometry_is_hairline_and_square_with_no_pills_or_glows():
    css = stylesheet()

    assert "999px" not in css
    assert "radial-gradient" not in css
    assert "drop-shadow" not in css
    # Radius tokens stay between 3 and 6 px; every literal radius is at most 6 px, apart from
    # the round chart focus dot.
    assert sorted(float(px) for px in RADIUS_TOKEN.findall(css)) == [3.0, 4.0, 6.0]
    for value in CSS_RADIUS.findall(css):
        if value.startswith("var(--radius") or value in {"0", "50%"}:
            continue
        assert re.fullmatch(r"\d+(\.\d+)?px", value), value
        assert float(value.removesuffix("px")) <= 6, value
    assert re.findall(r"\n([^{}\n]+) \{[^}]*border-radius: 50%", css) == [".focus-dot"]
    # Status indicators are 6px squares (labels, badges, panel headings, the connection tag).
    for selector in (
        ".card .label::before",
        ".badge::before",
        "section.panel h2::before",
        ".conn::before",
    ):
        rule = css.split(selector + " {", 1)[1].split("}", 1)[0]
        assert "width: 6px; height: 6px;" in rule, selector
        assert "border-radius" not in rule, selector


def test_kpi_cards_are_flat_cells_with_monospace_labels_and_no_meters(page: PageInspector):
    css = stylesheet()
    labels = re.findall(
        r'<div class="card" id="card-[a-z]+"[^>]*><div class="label">([^<]+)</div>',
        dashboard.render_dashboard("n"),
    )

    assert [label.upper() for label in labels] == [
        "SYSTEM READINESS",
        "MONITORS",
        "UP",
        "DOWN",
        "PAUSED",
        "INCIDENTS",
        "LAST AUDIT",
    ]
    label_rule = css.split(".card .label {", 1)[1].split("}", 1)[0]
    assert "var(--mono)" in label_rule
    assert "text-transform: uppercase" in label_rule
    value_rule = css.split(".card .value {", 1)[1].split("}", 1)[0]
    assert "var(--mono)" in value_rule
    assert "font-variant-numeric: tabular-nums" in value_rule
    # No meter bars, glows or beacons on the cards.
    assert not [attrs for _, attrs in page.tags if attrs.get("data-field") == "meter"]
    for gone in (".meter", ".beacon", ".card::before", "--card-glow", "function setMeter("):
        assert gone not in dashboard.render_dashboard("n"), gone
    assert "function setCard(id, value, sub, tone) {" in page.script


def test_primary_actions_are_monochrome_and_colour_marks_only_telemetry():
    css = stylesheet()

    # Dark: a #f8fafc button with #09090b text; light: #09090b with #ffffff text.
    assert "--primary: light-dark(#09090b, #f8fafc);" in css
    assert "--primary-ink: light-dark(#ffffff, #09090b);" in css
    primary = css.split("button.primary {", 1)[1].split("}", 1)[0]
    assert "background: var(--primary);" in primary
    assert "color: var(--primary-ink);" in primary
    assert ".switch input:checked { background: var(--primary);" in css
    # The indigo accent of #44 is gone.
    for indigo in (
        "#7c89ff",
        "#5e6cf2",
        "#5160e0",
        "#4150d0",
        "#3f2bd6",
        "124, 137, 255",
        "--accent",
    ):
        assert indigo not in css, indigo
    # Emerald, amber and crimson are telemetry tokens only.
    assert "--good-solid: light-dark(#059669, #10b981);" in css
    assert "--warning-solid: light-dark(#d97706, #f59e0b);" in css
    assert "--critical-solid: light-dark(#e11d48, #f43f5e);" in css


def test_section_headers_read_as_technical_breadcrumbs(page: PageInspector):
    css = stylesheet()
    script = page.script
    metas = [attrs["id"] for tag, attrs in page.tags if attrs.get("class") == "meta"]

    # #50 added ALERTS · 25 RECENT after the incidents panel.
    # LIVE AUDIT REPORTS · 20 NEWEST OF 137 tells what the capped list covers.
    assert metas == [
        "monitors-count",
        "monitors-window",
        "incidents-count",
        "alerts-count",
        "audits-count",
    ]
    assert not [attrs for _, attrs in page.tags if attrs.get("class") == "chip"]
    # MONITORS · 1 TOTAL · 24H and INCIDENTS · 0 OPEN: the CSS adds the dots and the case.
    assert '.meta::before { content: "·";' in css
    heading = css.split("section.panel h2 {", 1)[1].split("}", 1)[0]
    assert "text-transform: uppercase" in heading
    assert "var(--mono)" in heading
    assert "text-transform: uppercase" in css.split(".meta {", 1)[1].split("}", 1)[0]
    assert '$("monitors-count").textContent = `${monitors.length} total`;' in script
    assert "`${shown} · loading ${state.window}…`" in script
    assert '$("incidents-count").textContent = `${openTotal} open`;' in script


def test_theme_toggle_follows_the_os_until_pressed_then_pins_the_choice(page: PageInspector):
    css = stylesheet()
    script = page.script
    [toggle] = [attrs for tag, attrs in page.tags if attrs.get("id") == "theme-toggle"]

    assert toggle["type"] == "button"
    assert {"icon-sun", "icon-moon"} <= {
        attrs.get("class") for tag, attrs in page.tags if tag == "svg"
    }
    assert "theme-label" in page.ids
    # First visit: the OS preference drives every light-dark() token, with no script involved.
    assert ":root {\n  color-scheme: dark light;" in css
    assert css.count("light-dark(") >= 20
    assert ':root[data-theme="dark"] { color-scheme: dark; }' in css
    assert ':root[data-theme="light"] { color-scheme: light; }' in css
    assert 'window.matchMedia("(prefers-color-scheme: light)")' in script
    # A stored choice is applied before anything renders; pressing the toggle switches at once.
    assert "if (pinnedTheme) document.documentElement.dataset.theme = pinnedTheme;" in script
    assert script.index("const pinnedTheme = storedTheme();") < script.index("const state = {")
    assert "document.documentElement.dataset.theme = theme;" in script
    assert (
        '$("theme-toggle").addEventListener("click", () => '
        'setTheme(currentTheme() === "dark" ? "light" : "dark"));'
    ) in script
    assert 'prefersLight.addEventListener("change", renderThemeToggle);' in script


def test_refresh_is_a_compact_icon_button_that_spins_while_loading(page: PageInspector):
    css = stylesheet()
    script = page.script
    rendered = dashboard.render_dashboard("n")
    button = rendered.split('<button type="button" id="refresh-button"', 1)[1].split(
        "</button>", 1
    )[0]

    assert '<svg class="refresh-icon"' in button
    assert button.endswith(">Refresh")
    assert "--control-h: 28px;" in css
    assert "height: var(--control-h);" in css.split("\nbutton {", 1)[1].split("}", 1)[0]
    assert "height: var(--control-h);" in css.split(".segmented {", 1)[1].split("}", 1)[0]
    assert '.refresh-icon[data-spin="true"] { animation: spin' in css
    # The spin starts with the fetch and ends on a full turn once it lands.
    body = script.split("function refresh() {", 1)[1].split("\n  }\n", 1)[0]
    assert body.index("setRefreshing(true);") < body.index("await refreshOnce();")
    assert body.index("await refreshOnce();") < body.index("setRefreshing(false);")
    assert 'button.setAttribute("aria-busy", String(busy));' in script
    assert 'icon.addEventListener("animationiteration", stop, { once: true });' in script
    # The minimal auto-refresh switch.
    assert (
        '<input type="checkbox" id="auto-refresh"> Auto <span class="unit">10s</span>' in rendered
    )


def test_empty_tables_show_one_full_width_line_without_a_placeholder_box(page: PageInspector):
    css = stylesheet()
    empty = css.split(".empty {", 1)[1].split("}", 1)[0]

    assert ".empty::before" not in css
    assert "white-space: nowrap" in empty
    assert "display: grid" not in empty
    assert '$("incidents-empty").textContent = "No incidents recorded";' in page.script
    assert '"No recent deliveries" : "Webhook configured · no recent deliveries"' in page.script
    for table in ("monitors", "incidents", "alerts", "audits"):
        rendered = dashboard.render_dashboard("n")
        assert rendered.index(f'id="{table}-table"') < rendered.index(f'id="{table}-empty"')


# --- #48: TLS certificate expiry --------------------------------------------------------------


def test_the_tls_column_sits_between_p99_and_last_check():
    rendered = dashboard.render_dashboard("n")
    head = rendered.split('<table id="monitors-table">', 1)[1].split("</thead>", 1)[0]
    headings = re.findall(r"<th[^>]*>([^<]+)</th>", head)

    assert headings == [
        "Status",
        "Monitor",
        "Last 30 checks",
        "Uptime 24h",
        "p50",
        "p95",
        "p99",
        "TLS",
        "Last check",
        "Actions",
    ]
    assert len(headings) == 10  # MONITOR_COLUMNS
    assert '<th scope="col" class="num" id="tls-heading"' in head


def test_the_tls_cell_reads_only_monitor_read_fields(page: PageInspector):
    script = page.script
    fields = set(re.findall(r"monitor\.(tls_\w+)", script))

    assert fields == {"tls_expires_at", "tls_alert_level"}
    assert fields <= set(MonitorRead.model_fields)
    # One cell per row, right after p99.
    row = script.split("function renderMonitors(monitors, uptimes) {", 1)[1]
    assert (
        row.index("latency.p99")
        < row.index("tlsCell(monitor),")
        < row.index("lastCheckCell(monitor),")
    )


def test_the_tls_cell_uses_the_worker_thresholds_and_compact_labels(page: PageInspector):
    script = page.script
    status = script.split("function tlsStatus(monitor) {", 1)[1].split("\n  }\n", 1)[0]

    # The same thresholds as the worker's policy (§7.3).
    assert f"const TLS_WARNING_DAYS = {WARNING_WITHIN.days};" in script
    assert f"const TLS_CRITICAL_DAYS = {CRITICAL_WITHIN.days};" in script
    assert "const DAY_MS = 86400000;" in script
    # Whole days, rounded down: "64d"; "exp" once expired; amber from 14 days, crimson from 7.
    assert "const days = Math.floor(remaining / DAY_MS);" in status
    assert 'const expired = remaining <= 0 || monitor.tls_alert_level === "expired";' in status
    assert 'if (expired || remaining <= TLS_CRITICAL_DAYS * DAY_MS) tone = "critical";' in status
    assert 'else if (remaining <= TLS_WARNING_DAYS * DAY_MS) tone = "warning";' in status
    assert 'text: expired ? "exp" : `${days}d`' in status
    # HTTP targets and unknown certificates show an em dash.
    assert "if (!isHttps(monitor)) return null;" in status
    cell = script.split("function tlsCell(monitor) {", 1)[1].split("\n  }\n", 1)[0]
    assert "text: EMPTY" in cell
    assert 'const EMPTY = "—";' in script
    assert 'el("span", { class: "tls-days", "data-tone": tls.tone, text: tls.text })' in cell


def test_the_tls_marker_is_a_static_six_pixel_square_in_telemetry_colours():
    css = stylesheet()
    marker = css.split(".tls-days::before {", 1)[1].split("}", 1)[0]

    assert "width: 6px; height: 6px;" in marker
    assert "border-radius" not in marker
    assert '.tls-days[data-tone="warning"]::before { background: var(--warning-solid); }' in css
    assert '.tls-days[data-tone="critical"]::before { background: var(--critical-solid); }' in css
    assert '.tls-days[data-tone="warning"] { color: var(--warning); }' in css
    assert '.tls-days[data-tone="critical"] { color: var(--critical); }' in css
    # Narrow: the column shrinks to its content so the table fits at 1366 px.
    assert "td.tls { width: 1%;" in css


def test_the_checks_drawer_header_shows_the_exact_tls_expiry(page: PageInspector):
    script = page.script
    drawer = script.split("function checksRow(monitor) {", 1)[1].split("\n  }\n", 1)[0]
    header = script.split("function tlsHeader(monitor) {", 1)[1].split("\n  }\n", 1)[0]
    exact = script.split("function formatUtc(iso) {", 1)[1].split("\n  }\n", 1)[0]

    # The header comes first, before the loading, error, empty and chart branches.
    assert drawer.index("drawer.append(tlsHeader(monitor));") < drawer.index("if (!data) {")
    assert 'el("div", { class: "drawer-head"' in header
    assert "formatUtc(tls.expiresAt)" in header
    assert "Not applicable · HTTP target" in header
    assert "Not inspected · TLS verification off" in header
    # Exact to the second, in UTC, independent of the browser locale.
    assert "date.toISOString().slice(0, 19)" in exact
    assert "UTC`" in exact
    css = stylesheet()
    head = css.split(".drawer-head {", 1)[1].split("}", 1)[0]
    assert "border-bottom: 1px solid var(--line);" in head
    assert "text-transform: uppercase" in head


# --- #50: alert delivery log, test alert, KPI captions -----------------------------------------


def test_the_alerts_panel_follows_incidents_with_the_delivery_log_columns():
    rendered = dashboard.render_dashboard("n")
    head = rendered.split('<table id="alerts-table">', 1)[1].split("</thead>", 1)[0]
    headings = re.findall(r"<th[^>]*>([^<]+)</th>", head)

    assert headings == ["Time", "Event", "Monitor", "Status", "Attempts", "HTTP", "Detail"]
    assert "const ALERT_COLUMNS = 7;" in rendered
    order = [rendered.index(f'id="{panel}-panel"') for panel in ("incidents", "alerts")]
    assert order == sorted(order)
    assert '<h2 id="alerts-heading">Alerts</h2>' in rendered
    # ALERTS · 25 RECENT: the CSS adds the dot and the case to the meta text.
    assert '$("alerts-count").textContent = `${page.items.length} recent`;' in rendered


def test_the_delivery_log_loads_the_newest_twenty_five_with_the_other_lists(page: PageInspector):
    script = page.script

    assert "const ALERT_LIMIT = 25;" in script
    assert 'api("GET", "api/v1/alerts/deliveries", { query: { limit: ALERT_LIMIT } })' in script
    # Rows are built with el()/textContent only: titles and errors are untrusted text.
    render = script.split("function renderAlerts(page, alerting) {", 1)[1].split("\n  }\n", 1)[0]
    assert "text: delivery.title" in render
    assert "text: delivery.error_summary" in render
    assert "innerHTML" not in render
    assert 'const DELIVERY_TONES = { delivered: "good", failed: "critical" };' in script


def test_the_alerts_panel_judges_the_worker_before_its_webhook_and_the_queue(page: PageInspector):
    """ADR-18: the worker sends real alerts, so the API's own setting never decides alone."""
    line = page.script.split("function alertingLine(alerting) {", 1)[1].split("\n  }\n", 1)[0]
    states = [
        'if (alerting.worker !== "ok")',
        "Alerts are not being sent",
        "if (alerting.worker_webhook_configured === null)",
        "Webhook state unknown · update and restart the worker",
        "if (!alerting.worker_webhook_configured)",
        "only the API has one: Test alert works, but real alerts are not sent",
        "No webhook configured on the worker",
        "if (waiting)",
        "if (!alerting.api_webhook_configured)",
        "return null;",
    ]

    positions = [line.index(state) for state in states]

    assert positions == sorted(positions)
    # Waiting alerts show in every state, with their age.
    assert line.count("${more}") == 3
    assert "waiting · oldest ${ago(alerting.oldest_pending_at)}" in line
    render = page.script.split("function renderAlerts(page, alerting) {", 1)[1]
    assert '$("alerts-status").textContent = status ? status.text : "";' in render
    [node] = [attrs for _, attrs in page.tags if attrs.get("id") == "alerts-status"]
    assert node["class"] == "coverage"
    assert "hidden" in node


def test_the_alerts_panel_is_only_green_while_alerts_can_go_out(page: PageInspector):
    render = page.script.split("function renderAlerts(page, alerting) {", 1)[1]
    render = render.split("\n  }\n", 1)[0]

    assert (
        'const ready = alerting.worker === "ok" && alerting.worker_webhook_configured === true;'
        in render
    )
    assert 'let health = latest && ready ? "good" : "";' in render


def test_the_test_alert_button_is_a_monochrome_primary_that_is_busy_while_sending(
    page: PageInspector,
):
    [button] = [attrs for tag, attrs in page.tags if attrs.get("id") == "test-alert-button"]
    script = page.script
    busy = script.split("function setTestAlertBusy(busy) {", 1)[1].split("\n  }\n", 1)[0]

    assert button["class"] == "primary"
    assert button["type"] == "button"
    assert button["aria-busy"] == "false"
    assert "button.disabled = busy;" in busy
    assert 'button.setAttribute("aria-busy", String(busy));' in busy
    assert '"Sending…" : "Test alert"' in busy
    assert '$("test-alert-button").addEventListener("click", sendTestAlert);' in script
    assert '#test-alert-button[aria-busy="true"] { cursor: progress; }' in stylesheet()


def test_the_test_alert_reports_every_outcome_as_a_toast(page: PageInspector):
    send = page.script.split("async function sendTestAlert() {", 1)[1].split("\n  }\n", 1)[0]

    assert 'api("POST", "api/v1/alerts/test")' in send
    assert 'if ($("test-alert-button").getAttribute("aria-busy") === "true") return;' in send
    assert '"ok", { key: "test-alert" }' in send
    assert '"error", { key: "test-alert" }' in send
    assert 'error.code === "webhook_not_configured"' in send
    assert "set PULSEOPS_ALERT_WEBHOOK_URL and restart PulseOps to send test alerts." in send
    assert "error.status === 401" in send
    # The button is released on every path, and a sent alert refreshes the log.
    assert "} finally {\n      setTestAlertBusy(false);" in send
    assert send.rstrip().endswith("await refresh();")


# The KPI caption is one 11px monospace line; at 1366px each card is about 150px wide.
KPI_CAPTION_MAX: Final = 16


def test_kpi_captions_are_short_enough_to_never_clip_mid_word():
    rendered = dashboard.render_dashboard("n")
    captions = dict(
        re.findall(
            r'<div class="card" id="(card-[a-z]+)"[^>]*>.*?<div class="sub" data-field="sub">'
            r"([^<]*)</div>",
            rendered,
        )
    )

    # No caption claims anything before data is loaded: the script writes them all.
    assert set(captions.values()) == {""}
    script = inspect(rendered).script
    # Down counts monitors, matching its number; only the Incidents card talks of incidents.
    down = re.findall(r'"([^"]+)"', function_body(script, "function downCaption(down, current) {"))
    assert down == ["monitor failing", "monitors failing", "none failing", "none known"]
    assert 'counts.paused ? "not scheduled" : "none paused"' in script
    up = re.findall(r'"([^"]+)"', function_body(script, "function upCaption(up) {"))
    written = {*down, "not scheduled", "none paused", "99 checks failed", "99 acked in list", *up}
    assert {"last check ok", "last check n/a", "none up"} <= written
    assert all(len(caption) <= KPI_CAPTION_MAX for caption in written), written
    # The long explanations moved into the card tooltips.
    for card in ("card-up", "card-down", "card-paused"):
        [attrs] = [attrs for _, attrs in inspect(rendered).tags if attrs.get("id") == card]
        assert attrs["title"]


def test_the_last_audit_caption_is_a_relative_age_with_the_source_in_its_tooltip(
    page: PageInspector,
):
    script = page.script

    assert ('setCard("card-audit", verdict.label, ago(latest.created_at), verdict.tone);') in script
    assert (
        '$("card-audit").querySelector(\'[data-field="sub"]\').title = '
        "`${latest.source_name} · ${formatTime(latest.created_at)}`;"
    ) in script
    assert 'setCard("card-audit", EMPTY, "no reports yet", "neutral");' in script


# --- #52: favicon, header and typography polish, responsive layout ----------------------------


def test_the_tab_title_is_concise_and_the_favicon_is_the_svg_mark(page: PageInspector):
    rendered = dashboard.render_dashboard("n")

    assert "<title>PulseOps</title>" in rendered
    links = [attrs for tag, attrs in page.tags if tag == "link"]
    assert links == [{"rel": "icon", "type": "image/svg+xml", "href": "favicon.svg"}]
    assert 'href="data:,"' not in rendered


def test_the_header_wordmark_is_larger_and_bold_without_a_version_subtitle(page: PageInspector):
    css = stylesheet()
    rendered = dashboard.render_dashboard("n")

    assert '<h1 class="brand" translate="no">PulseOps</h1>' in rendered
    assert "<small>" not in rendered
    assert ".brand small" not in css
    assert "__PULSEOPS_VERSION__" not in dashboard.TEMPLATE
    assert not hasattr(dashboard, "VERSION_PLACEHOLDER")
    brand = css.split(".brand {", 1)[1].split("}", 1)[0]
    assert "font-size: 19px; font-weight: 700;" in brand
    assert "letter-spacing: -0.02em;" in brand


def test_the_header_links_the_status_page_in_a_new_tab(page: PageInspector):
    [link] = [attrs for tag, attrs in page.tags if attrs.get("id") == "status-link"]

    assert link["href"] == "status"  # relative: works behind a path prefix, like the API calls
    assert link["target"] == "_blank"
    assert link["rel"] == "noopener noreferrer"
    rendered = dashboard.render_dashboard("n")
    assert rendered.index('id="status-link"') < rendered.index('id="theme-toggle"')
    assert ".header-link {" in stylesheet()


@pytest.mark.parametrize(
    ("selector", "weight"),
    [
        ("section.panel h2 {", "font: 700 var(--fs-data)/1 var(--mono);"),
        (".card .label {", "font: 600 var(--fs-label)/1 var(--mono);"),
        (".card .value {", "font: 600 var(--fs-value)/1 var(--mono);"),
        ("\nth {", "font: 600 var(--fs-label)/1 var(--mono);"),
        (".segmented button {", "font: 600 var(--fs-data)/1 var(--mono);"),
        (".toolbar-label {", "font: 600 var(--fs-label)/1 var(--mono);"),
        (".filters button {", "font-weight: 600;"),
        (".m-name {", "font-size: var(--fs-body); font-weight: 600;"),
    ],
)
def test_headings_labels_and_controls_get_stronger_weights(selector: str, weight: str):
    rule = stylesheet().split(selector, 1)[1].split("}", 1)[0]

    assert weight in rule, selector


def test_labels_and_headers_use_the_secondary_ink_for_clearer_contrast():
    css = stylesheet()

    for selector in (".card .label {", "\nth {", ".segmented button {", ".toolbar-label {"):
        rule = css.split(selector, 1)[1].split("}", 1)[0]
        assert "color: var(--ink-2);" in rule, selector


def test_the_kpi_strip_reflows_at_the_tablet_and_phone_breakpoints():
    css = stylesheet()
    tablet = css.split("@media (max-width: 1100px) {", 1)[1].split("\n}\n", 1)[0]
    # The last 560px block (the first one only narrows the add-monitor form).
    phone = css.rsplit("@media (max-width: 560px) {\n", 1)[1].split("\n}", 1)[0]

    assert ".cards { display: grid; grid-template-columns: repeat(7, minmax(0, 1fr));" in css
    assert ".cards { grid-template-columns: repeat(4, minmax(0, 1fr)); }" in tablet
    # Readiness spans two cells, so 7 cards fill 4 + 4 on tablets and 2 + 2 + 2 + 2 on phones.
    assert "#card-readiness { grid-column: span 2; }" in tablet
    assert ".cards { grid-template-columns: repeat(2, minmax(0, 1fr)); }" in phone


def test_kpi_words_are_larger_than_titles_and_never_wrap():
    css = stylesheet()
    word = '.card[data-kind="status"] .value {'
    rule = css.split(word, 1)[1].split("}", 1)[0]
    narrow = css.split("@media (min-width: 1101px) and (max-width: 1279px) {", 1)[1]

    assert "--fs-title: 15px; --fs-word: 18px; --fs-value: 26px;" in css
    assert "font-size: var(--fs-word);" in rule
    assert "white-space: nowrap;" in rule
    # Seven cells below 1280px are too narrow for the larger words.
    assert f"{word} font-size: var(--fs-title);" in narrow.split("\n}", 1)[0]


def test_tables_stack_into_labelled_rows_at_768px(page: PageInspector):
    css = stylesheet()
    rendered = dashboard.render_dashboard("n")
    phone = css.split("@media (max-width: 768px) {", 1)[1].split("\n}\n", 1)[0]

    for table in ("monitors", "incidents", "alerts", "audits"):
        assert f'<div class="table-wrap stack">\n      <table id="{table}-table">' in rendered
        assert f'labelCells($("{table}-table"));' in page.script
    assert ".stack > table > thead {" in phone
    assert "content: attr(data-label);" in phone
    # The card title is the monitor name; actions wrap as full-size buttons.
    assert ".stack > table > tbody > tr > td.monitor { order: -1;" in phone
    assert "td.actions { display: flex; flex-wrap: wrap;" in phone
    # Labels are copied from the static header text into an attribute, never as markup.
    label = page.script.split("function labelCells(table) {", 1)[1].split("\n  }\n", 1)[0]
    assert "cell.dataset.label = labels[index];" in label
    assert "if (row.cells.length !== labels.length) continue;" in label
    # The drawer's own runs table scrolls inside its card instead of wrapping mid-word.
    assert (
        ".drawer .table-wrap td:not(.error), .drawer .table-wrap th { white-space: nowrap; }"
        in phone
    )


# --- #54: edit a monitor from the dashboard --------------------------------------------------


def function_body(script: str, signature: str) -> str:
    """The body of the top-level script function that starts with ``signature``."""
    return script.split(signature, 1)[1].split("\n  }\n", 1)[0]


def test_each_monitor_row_has_an_edit_action_between_pause_and_checks(page: PageInspector):
    row = function_body(page.script, "function renderMonitors(monitors, uptimes) {")
    actions = row.split('el("td", { class: "actions" },', 1)[1]
    button = function_body(page.script, "function editButton(monitor) {")

    order = [
        actions.index('actionButton("Check now"'),
        actions.index('actionButton(monitor.enabled ? "Pause" : "Resume"'),
        actions.index("editButton(monitor)"),
        actions.index("checksToggle"),
        actions.index("moreButton(monitor)"),
    ]
    assert order == sorted(order)
    # Delete is not a button of the row: it sits apart, in the row's menu.
    assert "Delete" not in actions
    # A plain monochrome action like Check now (no tone), findable after a refresh.
    assert 'actionButton("Edit", () => openEditDialog(monitor), "roomy-only")' in button
    assert 'button.dataset.action = "edit";' in button


def test_the_edit_button_is_in_the_stacked_mobile_card_actions():
    css = stylesheet()
    phone = css.split("@media (max-width: 768px) {", 1)[1].split("\n}\n", 1)[0]

    # The same `td.actions` cell, so Edit wraps as a field-height button with the others.
    assert ".stack > table > tbody > tr > td.actions button { height: var(--field-h);" in phone
    # `roomy-only` hides Edit between the phone and desktop layouts only, where the menu has it.
    middle = css.split("@media (min-width: 769px) and (max-width: 1279px) {", 1)[1]
    assert ".roomy-only { display: none; }" in middle.split("\n}\n", 1)[0]
    assert ".roomy-only { display: none; }" not in phone


def test_edit_reuses_the_monitor_modal_prefilled_from_monitor_read(page: PageInspector):
    script = page.script
    opener = function_body(script, "function openEditDialog(monitor) {")
    fill = function_body(script, "function fillMonitorForm(monitor) {")
    mode = function_body(script, "function setDialogMode(monitor) {")
    filled = set(re.findall(r'"(\w+)"', fill.split("]) {", 1)[0])) | set(
        re.findall(r'field\(form, "(\w+)"\)', fill)
    )

    assert opener.index("resetMonitorForm();") < opener.index("fillMonitorForm(monitor);")
    assert "showMonitorDialog();" in opener
    # Every form field is prefilled, each from a MonitorRead field of the same name.
    assert filled == page.form_fields["monitor-form"]
    assert filled <= set(MonitorRead.model_fields)
    assert 'monitor.expected_status_codes.join(", ")' in fill
    assert 'field(form, "keyword").value = monitor.keyword || "";' in fill
    assert 'field(form, "verify_tls").checked = monitor.verify_tls;' in fill
    # Edit mode relabels the modal and hides the add-only presets.
    assert '"Edit monitor" : "Add monitor"' in mode
    assert '$("monitor-presets").hidden = editing;' in mode
    assert '"Save changes" : "Create monitor"' in mode
    assert "incidents and alert deliveries are kept" in mode


def test_edit_patches_only_the_changed_fields_through_the_existing_route(
    app: FastAPI, page: PageInspector
):
    script = page.script
    changes = function_body(script, "function monitorChanges(form, monitor) {")
    values = function_body(script, "function monitorValues(form) {")
    save = function_body(script, "async function saveMonitorChanges(form, monitor) {")
    patch = app.openapi()["paths"]["/api/v1/monitors/{monitor_id}"]["patch"]
    body = patch["requestBody"]["content"]["application/json"]["schema"]

    # The unchanged row 6 contract: PATCH with a MonitorUpdate body.
    assert body == {"$ref": "#/components/schemas/MonitorUpdate"}
    assert 'api("PATCH", "api/v1/monitors/{monitor_id}", {' in save
    assert "json: changes," in save
    # A field is sent only when it differs from the MonitorRead the modal opened with.
    assert (
        "if (JSON.stringify(value) !== JSON.stringify(current)) changes[name] = value;" in changes
    )
    # A cleared keyword becomes null (MonitorUpdate's one nullable field); TLS is a boolean.
    assert 'keyword: String(data.get("keyword") || "").trim() || null,' in values
    assert 'verify_tls: data.get("verify_tls") !== null,' in values
    # An unchanged form closes without a request.
    assert save.index("if (!Object.keys(changes).length) {") < save.index('api("PATCH"')
    assert "No changes to ${monitor.name}." in save


def test_create_still_sends_only_monitor_create_fields_without_nulls(page: PageInspector):
    payload = function_body(page.script, "function monitorPayload(form) {")

    assert "const payload = monitorValues(form);" in payload
    assert "if (!payload.expected_status_codes.length) delete payload.expected_status_codes;" in (
        payload
    )
    assert "if (payload.keyword === null) delete payload.keyword;" in payload


def test_edit_errors_stay_in_the_modal_and_success_toasts_and_refreshes(page: PageInspector):
    script = page.script
    submit = function_body(script, "async function submitMonitor(event) {")
    save = function_body(script, "async function saveMonitorChanges(form, monitor) {")

    assert "if (state.editing) await saveMonitorChanges(form, state.editing);" in submit
    # 422 validation, 409 monitor_name_taken and 404 problem details land in the form.
    assert 'formError(form, error.status === 401 ? "Unauthorized: connect' in submit
    assert "const [refused, rest] = serverProblems(form, error);" in submit
    assert "showFieldErrors(form, refused);" in submit
    assert "error.message" in function_body(script, "function serverProblems(form, error) {")
    # The modal closes only once the PATCH succeeded (an error throws before it).
    assert save.index('api("PATCH"') < save.rindex("closeMonitorDialog();")
    assert (
        'notify(`Monitor ${updated.name} updated; changes apply from its next check.`, "ok");'
        in (save)
    )
    assert save.rstrip().endswith("await refresh();")


def test_closing_an_edit_resets_the_modal_for_the_next_add(page: PageInspector):
    # On the dialog's own `close` event, so every way out resets the form.
    assert '$("monitor-dialog").addEventListener("close", monitorDialogClosed);' in page.script
    close = function_body(page.script, "function monitorDialogClosed() {")
    opener = function_body(page.script, "function openMonitorDialog() {")

    assert "resetMonitorForm();" in close
    assert "setDialogMode(null);" in close
    # Focus goes back to the row's Edit button, found by id without building a selector.
    assert 'rowButton(edited.id, "edit") || rowButton(edited.id, "more")' in close
    assert "setDialogMode(null);" in opener


def test_the_verify_tls_toggle_is_a_monochrome_switch_checked_by_default(page: PageInspector):
    rendered = dashboard.render_dashboard("n")
    [toggle] = [
        attrs for tag, attrs in page.tags if tag == "input" and attrs.get("name") == "verify_tls"
    ]

    assert toggle["type"] == "checkbox"
    assert "checked" in toggle
    assert '<label class="switch span-2"' in rendered


# --- Refreshes: honest failure states, and rows that keep focus and busy state ----------------


def test_a_failed_refresh_never_stamps_the_data_as_updated(page: PageInspector):
    script = page.script
    refresh = function_body(script, "async function refreshOnce() {")
    success, failure = refresh.split("} catch (error) {", 1)
    updated = function_body(script, "function showUpdated(failed) {")

    # Only a successful load moves the time; a failure marks the line and keeps the old time.
    assert script.count("state.loadedAt = new Date();") == 1
    assert "state.loadedAt = new Date();" in success
    assert "showUpdated(false);" in success
    assert "showUpdated(true);" in failure
    assert "Update failed · data from ${at}" in updated
    # The failed state outranks the green auto-refresh marker.
    css = stylesheet()
    assert css.index('.updated[data-live="true"][data-state="ok"]::before') < css.index(
        '.updated[data-state="error"]::before { background: var(--critical-solid); }'
    )


def test_a_window_that_fails_to_load_falls_back_to_the_one_on_screen(page: PageInspector):
    script = page.script
    load = function_body(script, "async function loadData() {")
    failure = function_body(script, "async function refreshOnce() {").split("} catch", 1)[1]

    # Captured when the overview is requested, for all its pages, recorded once their data is rendered.
    assert (
        load.index("const loadedWindow = state.window;")
        < load.index("fetchOverview(loadedWindow)")
        < load.index("state.loadedWindow = loadedWindow;")
    )
    assert "state.loaded && !state.again && state.loadedWindow !== failedWindow" in failure
    assert "if (reverted) applyWindow(state.loadedWindow);" in failure


def test_an_unreachable_api_does_not_ask_for_a_token(page: PageInspector):
    refresh = function_body(page.script, "async function refreshOnce() {")
    unauthorized, other = refresh.split("if (error.status === 401) {", 1)[1].split("} else {", 1)

    assert "clearData();" in unauthorized
    assert 'clearData("Could not load data · press Refresh");' in other
    assert 'function clearData(reason = "Not loaded · connect with an API token") {' in page.script


def test_a_refresh_patches_keyed_rows_instead_of_rebuilding_them(page: PageInspector):
    script = page.script

    for body in ("monitors-body", "incidents-body", "audits-body"):
        assert f'patchRows("{body}", rows);' in script
        assert f'$("{body}").replaceChildren(...rows)' not in script
    for key in (
        "`monitor:${monitor.id}`",
        "`checks:${monitor.id}`",
        "`incident:${incident.id}`",
        "`report:${report.id}`",
        "`findings:${summary.id}:${state.severity}`",
    ):
        assert f'"data-key": {key}' in script
    # An open Evidence block and a busy button are page state that a new row never carries.
    kept = 'const KEPT_ATTRIBUTES = new Set(["open", "aria-disabled", "data-label", "data-more"]);'
    assert kept in script
    # A control that is gone hands focus to its panel's heading, not to <body>.
    patch = function_body(script, "function patchRows(bodyId, rows) {")
    assert 'body.closest("section").querySelector("h2")' in patch
    assert "target.focus({ preventScroll: true });" in patch


def test_a_row_action_runs_one_request_at_a_time_and_keeps_focus(page: PageInspector):
    button = function_body(page.script, "function actionButton(label, handler, className) {")
    action = function_body(page.script, "async function pressOnce(button, handler) {")

    guard = 'if (button.getAttribute("aria-disabled") === "true") return;'
    assert action.index(guard) < action.index('button.setAttribute("aria-disabled", "true");')
    # The handler is looked up on press, so a patched button acts on the newest row data.
    assert "pressOnce(button, () => buttonHandlers.get(button)())" in button
    assert "await handler();" in action
    assert 'button.removeAttribute("aria-disabled");' in action.split("} finally {", 1)[1]
    assert "button.disabled" not in action + button
    assert 'button:disabled, button[aria-disabled="true"] {' in stylesheet()


def test_the_window_switcher_draws_its_focus_ring_inside_the_clipped_group():
    css = stylesheet()

    assert "overflow: hidden;" in css.split(".segmented {", 1)[1].split("}", 1)[0]
    assert ".segmented button:focus-visible { outline-offset: -3px; }" in css


def test_the_latency_chart_speaks_each_inspected_check(page: PageInspector):
    script = page.script
    chart = function_body(script, "function latencyChart(runs, p95, scale) {")
    summary = function_body(script, "function runSummary(run) {")

    assert 'role: "slider"' in chart
    assert '"aria-valuemin": 1, "aria-valuemax": count' in chart
    assert 'chart.setAttribute("aria-valuetext", runSummary(point.run));' in chart
    for part in ("formatTime(run.started_at)", "run.outcome", "millis(run.duration_ms)"):
        assert part in summary


# --- Trust states: nothing on screen claims more than the API said ----------------------------


def test_connect_and_disconnect_end_the_session_of_every_running_read(page: PageInspector):
    script = page.script
    end = function_body(script, "function endSession() {")
    connect = function_body(script, "function connect(event) {")
    disconnect = function_body(script, "function disconnect() {")

    assert end.index("state.session.abort();") < end.index("state.session = new AbortController();")
    assert "state.inflight = null;" in end
    assert "state.again = false;" in end
    # The old session ends once the stored token changed and before the panels do.
    assert (
        connect.index("saveToken(") < connect.index("endSession();") < connect.index("refresh();")
    )
    assert (
        disconnect.index("forgetToken();")
        < disconnect.index("endSession();")
        < disconnect.index("clearData();")
    )
    # Only reads are aborted: a change already sent must not end up half-reported.
    assert 'const signal = method === "GET" ? state.session.signal : undefined;' in script


def test_an_answer_from_an_ended_session_is_dropped_before_it_renders(page: PageInspector):
    script = page.script
    guard = "if (session !== state.session) return;"
    load = function_body(script, "async function loadData() {")
    once = function_body(script, "async function refreshOnce() {")
    readiness = function_body(script, "async function loadReadiness() {")
    success, failure = once.split("} catch (error) {", 1)

    assert load.count(guard) == 2
    assert load.rindex(guard) < load.index("state.monitors = monitors;")
    assert success.index(guard) < success.index("state.loaded = true;")
    assert failure.index(guard) < failure.index("clearData();")
    assert readiness.count(guard) == 2
    # The per-row loads drop an answer whose drawer or row was cleared meanwhile.
    checks = function_body(script, "async function toggleChecks(monitorId) {")
    assert checks.index("if (!state.checksOpen.has(monitorId)) return;") < checks.index(
        "state.probeRuns.set(monitorId, runs);"
    )
    assert "if (state.lastReports !== page) return;" in script


@pytest.mark.parametrize(
    "signature",
    [
        "async function runAction(action, success) {",
        "async function createMonitor(form) {",
        "async function saveMonitorChanges(form, monitor) {",
        "async function submitAudit(event) {",
        "async function sendTestAlert() {",
    ],
)
def test_a_change_that_outlives_its_session_does_not_refresh(page: PageInspector, signature: str):
    body = function_body(page.script, signature)

    assert "const session = state.session;" in body
    assert body.index("if (session !== state.session) return;") < body.index("await refresh();")


def test_clearing_the_panels_resets_captions_tones_and_monitor_names(page: PageInspector):
    clear = page.script.split("function clearData(", 1)[1].split("\n  }\n", 1)[0]

    assert 'setCard(id, EMPTY, "", "neutral");' in clear
    for panel in ("monitors", "incidents", "alerts", "audits"):
        assert f'"{panel}-panel"' in clear.split(".dataset.health", 1)[0]
    assert '"audits-count"' in clear
    assert '$("audits-coverage").hidden = true;' in clear
    assert "state.auditTotals = null;" in clear
    # The names also fill the upload form's monitor list.
    assert clear.index("state.monitorNames.clear();") < clear.index("renderMonitorOptions([]);")


def test_only_a_completed_audit_with_parsed_lines_can_report_no_findings(page: PageInspector):
    script = page.script
    verdict = function_body(script, "function auditVerdict(report) {")
    view = function_body(script, "function findingsView(report) {")

    assert f'report.status === "{AuditStatus.FAILED}"' in verdict
    assert f'report.status !== "{AuditStatus.COMPLETED}"' in verdict
    assert 'report.max_severity === "none" && !report.lines_parsed' in verdict
    assert verdict.count("known: false") == 3
    assert verdict.count("known: true") == 1
    assert 'label: "FAILED", tone: "critical"' in verdict
    # The all-clear comes only after the reports without a result have returned.
    assert view.index("if (!verdict.known) {") < view.index("No findings: every rule")
    assert script.count("No findings: every rule") == 1
    assert "could not be checked" in view
    assert 'badge("UNKNOWN", "neutral", verdict.note)' in script


def test_a_capped_audit_list_says_what_it_leaves_out(app: FastAPI, page: PageInspector):
    script = page.script
    totals = function_body(script, "async function loadAuditTotals() {")
    coverage = function_body(script, "function renderCoverage(page) {")
    listing = app.openapi()["paths"]["/api/v1/audit-reports"]["get"]
    parameters = {parameter["name"] for parameter in listing["parameters"]}

    assert "const AUDIT_LIMIT = 20;" in script
    assert "reports.total > reports.items.length ? loadAuditTotals() : null," in script
    # Counted through the documented row 17 filters only.
    assert set(re.findall(r"(\w+):", " ".join(re.findall(r"query: \{([^}]*)\}", totals)))) == {
        "min_severity",
        "status",
        "limit",
    }
    assert {"min_severity", "status", "limit"} <= parameters
    assert f'status: "{AuditStatus.FAILED}", limit: 1' in totals
    assert "older critical" in coverage
    assert "the filters cover only these" in coverage
    # Totals that failed to load never read as "none".
    assert coverage.index("they could not be counted") < coverage.index("No older report is")
    # Older failed audits are counted, and are as loud as critical ones.
    assert "older failed" in coverage
    assert 'tone = critical || failed ? "critical" : "warning";' in coverage


def test_uptime_below_one_hundred_percent_never_reads_as_one_hundred(page: PageInspector):
    script = page.script

    assert "(perfect ? 100 : Math.min(Number(value), 99.99)).toFixed(2)" in script
    assert "uptime.successful_probes === uptime.total_probes" in script
    # One failure in 30 days of 10 s probes. Two decimals alone would undo the API's cap, so the
    # page clamps first: the same arithmetic, with the limit the shipped script uses.
    pct = uptime_pct(259_199, 259_200)
    assert pct == 99.999
    assert f"{pct:.2f}" == "100.00"
    [limit] = re.findall(r"Math\.min\(Number\(value\), ([\d.]+)\)", script)
    assert f"{min(pct, float(limit)):.2f}" == "99.99"


def test_last_check_ok_needs_a_successful_latest_check(page: PageInspector):
    script = page.script
    latest = function_body(script, "function latestCheck(monitor) {")
    caption = function_body(script, "function upCaption(up) {")
    fields = set(re.findall(r"monitor\.(\w+)", latest)) | set(
        re.findall(r"monitor\.(\w+)", function_body(script, "function statusTitle(monitor) {"))
    )

    assert fields <= set(MonitorRead.model_fields)
    assert 'if (monitor.consecutive_failures > 0) return "failed";' in latest
    assert 'run.outcome === "success" ? "ok" : "failed"' in latest
    assert caption.index("if (failed) return") < caption.index('"last check ok"')
    assert script.count('"last check ok"') == 2  # upCaption and the comment above it


def test_the_connection_tag_tells_an_error_answer_from_no_answer(page: PageInspector):
    script = page.script
    label = function_body(script, "function failureLabel(error) {")
    startup = script.rsplit("if (storedToken()) {", 1)[1]
    readiness = function_body(script, "async function loadReadiness() {")

    assert 'if (error instanceof NetworkError) return "Unreachable";' in label
    assert "`API error · HTTP ${error.status}`" in label
    assert script.count('"Unreachable"') == 1
    assert 'setCard("card-readiness", "Unknown", "API unreachable", "critical")' in readiness
    # A saved token alone is not a connection: only a loaded refresh sets "connected".
    assert 'setConnection("connecting", "Token saved · checking…");' in startup
    assert script.count('"connected"') == 1
    assert '"connected"' in function_body(script, "async function refreshOnce() {")


def test_the_update_marker_is_green_only_beside_loaded_data(page: PageInspector):
    css = stylesheet()
    [line] = [attrs for _, attrs in page.tags if attrs.get("id") == "last-updated"]

    assert line["data-state"] == "idle"
    assert 'failed ? "error" : at ? "ok" : "idle"' in page.script
    assert re.findall(r"(\.updated\S*::before) \{ background: var\(--good-solid\)", css) == [
        '.updated[data-live="true"][data-state="ok"]::before'
    ]


def test_chart_points_follow_time_and_the_axis_names_the_day(page: PageInspector):
    script = page.script
    positions = function_body(script, "function timePositions(runs) {")
    chart = function_body(script, "function latencyChart(runs, p95, scale) {")
    axis = function_body(script, "function axisLabels(firstIso, lastIso) {")

    assert "((time - start) / span) * 100" in positions
    assert "x: round(positions[index])," in chart
    # The pointer picks the nearest point in time, not an index in proportion to the width.
    assert "Math.abs(point.x - x) <= Math.abs(points[nearest].x - x)" in chart
    assert "* (count - 1)" not in chart
    assert "dates[0].toDateString() !== dates[1].toDateString()" in axis
    assert 'month: "short", day: "numeric"' in axis


# --- Freshness: a dead worker or a late check never looks healthy (§8.7) -----------------------


def test_worker_and_overdue_states_come_from_the_server_not_the_browser_clock(
    page: PageInspector,
):
    script = page.script
    current = function_body(script, "function isCurrent(monitor) {")
    ago = function_body(script, "function ago(iso) {")
    readiness = function_body(script, "async function loadReadiness() {")

    assert "return workerRunning() && !monitor.overdue;" in current
    assert "overdue" in MonitorRead.model_fields
    assert {"worker", "worker_last_seen_at", "generated_at"} <= set(ReadinessRead.model_fields)
    # Ages use the server's time; nothing in the script compares an age with a threshold.
    assert "Date.now() + state.clockOffset" in ago
    assert "state.clockOffset = Date.parse(ready.generated_at) - Date.now();" in readiness
    # Without an answer the worker is not assumed to be alive.
    assert "state.readiness = null;" in readiness
    assert "return state.readiness !== null && state.readiness.worker ===" in script


def test_the_rows_wait_for_the_worker_state(page: PageInspector):
    load = function_body(page.script, "async function loadData() {")

    assert load.index("state.readinessLoad,") < load.index("renderMonitors(")


def test_the_readiness_card_is_green_only_with_a_live_worker(page: PageInspector):
    readiness = function_body(page.script, "async function loadReadiness() {")

    ready = 'if (workerRunning()) setCard("card-readiness", "Ready", "worker active", "good");'
    assert ready in readiness
    assert 'setCard("card-readiness", "No worker", "never seen", "warning")' in readiness
    assert 'setCard("card-readiness", "Worker stale", ' in readiness
    assert readiness.count('"good"') == 1


def test_the_schema_revision_is_only_in_the_readiness_tooltip(page: PageInspector):
    readiness = function_body(page.script, "async function loadReadiness() {")

    assert 'const revision = ready.revision ? ` (revision ${ready.revision})` : "";' in readiness
    assert (
        '$("card-readiness").title = '
        "`The API and its database are ready${revision}. ${workerNote()}`;"
    ) in readiness
    # Its two uses above are all there is: no caption shows the hash.
    assert page.script.count("ready.revision") == 2
    assert not [call for call in re.findall(r"setCard\([^;]*;", readiness) if "revision" in call]
    assert len("worker active") <= KPI_CAPTION_MAX


def test_stale_monitors_leave_the_up_count_and_both_captions_account_for_them(
    page: PageInspector,
):
    render = function_body(page.script, "function renderMonitors(monitors, uptimes) {")

    assert 'counts[isCurrent(monitor) ? "up" : "stale"] += 1;' in render
    assert "total - counts.up - counts.stale - counts.down - counts.paused" in render
    assert '`${counts.stale} ${counts.up ? "more " : ""}stale` : upCaption(up)' in render
    assert (
        "`${enabled}: ${counts.up} up, ${counts.stale} stale, ${counts.down} down, "
        "${unknown} unknown`"
    ) in render
    assert len("99 more stale") <= KPI_CAPTION_MAX
    # The panel is never green around rows that are not current.
    assert 'counts.down ? "critical" : late ? "warning" : counts.up ? "good" : ""' in render


def test_a_stale_up_row_says_so_and_a_down_row_stays_down(page: PageInspector):
    badge = function_body(page.script, "function statusBadge(monitor) {")
    cell = function_body(page.script, "function lastCheckCell(monitor) {")

    assert 'monitor.enabled && monitor.status === "up" && !isCurrent(monitor)' in badge
    assert 'badge("STALE", "warning",' in badge
    assert "if (!monitor.overdue) return cell;" in cell
    assert 'cell.dataset.tone = "warning";' in cell
    assert 'text: "overdue"' in cell


def test_the_update_line_never_looks_fresh_without_a_live_worker(page: PageInspector):
    show = function_body(page.script, "function showUpdated(failed) {")

    assert "const stale = Boolean(at) && !workerRunning();" in show
    assert "Checks not running · no worker seen" in show
    assert "Checks stopped · worker last seen" in show
    assert '.updated[data-state="stale"] { color: var(--warning); }' in stylesheet()


def test_every_failed_check_is_red_timeouts_included(page: PageInspector):
    css = stylesheet()

    for part in ("tick", "focus-dot"):
        rules = re.findall(rf'\n\.{part}\[data-outcome="failure"\][^{{]*\{{[^}}]*\}}', css)
        assert rules, part
        assert '[data-outcome="timeout"]' in rules[0], part
        assert "var(--critical-solid)" in rules[0], part
    # Chart markers are drawn only for failed checks: one red rule, with no exception by outcome.
    [marker] = re.findall(r"\n\.marker \{([^}]*)\}", css)
    assert "background: var(--critical-solid);" in marker
    assert ".marker[data-outcome" not in css
    assert 'timeout: "critical", error: "critical"' in page.script


# --- Contrast, overlays, units and page basics ------------------------------------------------

THEME_INDEX: Final = {"light": 0, "dark": 1}
LIGHT_DARK: Final = re.compile(r"(--[a-z0-9-]+): light-dark\((#[0-9a-f]{6}), (#[0-9a-f]{6})\);")
type Rgb = tuple[float, float, float]


def color_tokens(css: str) -> dict[str, tuple[str, str]]:
    """Return the (light, dark) hex pair of every colour token in the first ``:root`` rule."""
    root = css.split(":root {", 1)[1].split("\n}", 1)[0]
    return {name: (light, dark) for name, light, dark in LIGHT_DARK.findall(root)}


def rgb(color: str) -> Rgb:
    """Parse ``#rrggbb``."""
    return (int(color[1:3], 16), int(color[3:5], 16), int(color[5:7], 16))


def mix(top: Rgb, share: float, under: Rgb) -> Rgb:
    """Lay ``top`` over ``under`` at the given opacity, as ``color-mix(..., transparent)`` does."""
    red, green, blue = (t * share + u * (1 - share) for t, u in zip(top, under, strict=True))
    return (red, green, blue)


def contrast(first: Rgb, second: Rgb) -> float:
    """WCAG 2 contrast ratio of two opaque colours."""

    def luminance(color: Rgb) -> float:
        linear = [
            c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4
            for c in (channel / 255 for channel in color)
        ]
        return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]

    low, high = sorted((luminance(first), luminance(second)))
    return (high + 0.05) / (low + 0.05)


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_text_and_controls_meet_wcag_aa_on_every_surface(theme: str):
    tokens = {
        name: rgb(pair[THEME_INDEX[theme]]) for name, pair in color_tokens(stylesheet()).items()
    }

    for surface in ("--bg", "--panel", "--panel-head", "--field"):
        for ink in ("--ink", "--ink-2", "--ink-3", "--good", "--warning", "--critical", "--info"):
            ratio = contrast(tokens[ink], tokens[surface])
            assert ratio >= 4.5, (ink, surface, round(ratio, 2))
        # The confirming button's edge is `--critical-solid`: `--danger` alone is too dark in dark.
        for edge in ("--control", "--critical-solid"):
            assert contrast(tokens[edge], tokens[surface]) >= 3, (edge, surface)


def test_the_light_canvas_is_visibly_apart_from_its_panels():
    tokens = color_tokens(stylesheet())
    canvas, panel = rgb(tokens["--bg"][0]), rgb(tokens["--panel"][0])

    # It was 1.04:1, so panels were outlines on white.
    assert contrast(canvas, panel) >= 1.2


@pytest.mark.parametrize("theme", ["light", "dark"])
def test_every_rule_badge_is_readable_on_its_own_tint(theme: str):
    css = stylesheet()
    index = THEME_INDEX[theme]
    panel = rgb(color_tokens(css)["--panel"][index])
    badges = re.findall(
        r'\.rule\[data-rule="(AUD\d+)"\] \{ --rule: light-dark\((#\w{6}), (#\w{6})\); \}', css
    )

    assert {code for code, *_ in badges} == {f"AUD00{n}" for n in range(1, 8)}
    assert "background: color-mix(in srgb, var(--rule) 9%, transparent);" in css
    for code, *pair in badges:
        text = rgb(pair[index])
        ratio = contrast(text, mix(text, 0.09, panel))
        assert ratio >= 4.5, (code, round(ratio, 2))


def test_controls_use_the_control_border_and_cards_keep_their_dividers():
    css = stylesheet()

    for selector in ("button", ".token-entry", ".segmented"):
        rule = css.split(f"\n{selector} {{", 1)[1].split("}", 1)[0]
        assert "border: 1px solid var(--control);" in rule, selector
    # The dividers are the strip's own background seen through 1px gaps: no card can cover them.
    cards = css.split("\n.cards {", 1)[1].split("}", 1)[0]
    assert "gap: 1px;" in cards
    assert "background: var(--line);" in cards


def test_a_loading_window_keeps_its_figures_readable(page: PageInspector):
    css = stylesheet()

    stale = re.findall(r'table\[data-stale="true"\][^{]*\{[^}]*\}', css)
    assert stale
    assert not any("opacity" in rule for rule in stale)
    assert "opacity: 0.45" not in css
    assert '$("monitors-table").setAttribute("aria-busy"' in page.script


def test_a_failed_refresh_quiets_the_old_figures(page: PageInspector):
    css = stylesheet()
    updated = function_body(page.script, "function showUpdated(failed) {")

    assert '$("main").dataset.stale = String(failed && Boolean(at));' in updated
    assert 'main[data-stale="true"]' in css
    # An old outage keeps its colour in the heartbeats; an old success loses its green.
    assert 'main[data-stale="true"] .tick[data-outcome="success"]' in css
    assert 'main[data-stale="true"] .tick[data-outcome="failure"]' not in css


def test_the_confirmation_is_a_modal_alert_that_defaults_to_no(page: PageInspector):
    [dialog] = [attrs for _, attrs in page.tags if attrs.get("id") == "confirm-dialog"]
    ask = function_body(
        page.script, 'function askConfirmation({ title, body, accept, cancel = "Cancel" }) {'
    )

    assert dialog["role"] == "alertdialog"
    assert dialog["aria-labelledby"] == "confirm-title"
    assert dialog["aria-describedby"] == "confirm-body"
    assert "dialog.showModal();" in ask
    assert ask.index("showModal()") < ask.index('$("confirm-cancel").focus();')
    # Escape and the backdrop close without the accepting value.
    assert 'resolve(dialog.returnValue === "accept")' in ask
    assert 'dialog.returnValue = "";' in ask


def test_the_row_menu_holds_delete_and_works_from_the_keyboard(page: PageInspector):
    [menu] = [attrs for _, attrs in page.tags if attrs.get("id") == "row-menu"]
    items = [attrs for _, attrs in page.tags if attrs.get("role") == "menuitem"]
    keys = function_body(page.script, "function menuKey(event) {")
    close = function_body(page.script, "function closeRowMenu() {")

    assert menu["role"] == "menu"
    assert [item["data-command"] for item in items] == ["pause", "edit", "delete"]
    for key in ("ArrowDown", "ArrowUp", "Home", "End", "Escape", "Tab"):
        assert key in keys
    assert "if (inside) trigger.focus({ preventScroll: true });" in close
    assert "{ pause: togglePause, edit: openEditDialog, delete: deleteMonitor }" in page.script


def test_unsaved_edits_are_not_dropped_by_escape_or_the_backdrop(page: PageInspector):
    script = page.script
    dismiss = function_body(script, "async function dismissMonitorDialog() {")

    assert dismiss.index("if (hasUnsavedEdits()) {") < dismiss.index("askConfirmation({")
    assert dismiss.index("if (!discard) return;") < dismiss.index("closeMonitorDialog();")
    assert 'onBackdropClick($("monitor-dialog"), dismissMonitorDialog);' in script
    assert '$("close-monitor-button").addEventListener("click", dismissMonitorDialog);' in script
    cancel = script.split('$("monitor-dialog").addEventListener("cancel", (event) => {', 1)[1]
    assert "event.preventDefault();" in cancel.split("});", 1)[0]
    assert 'window.addEventListener("beforeunload"' in script


def test_each_form_field_owns_its_label_and_its_error(page: PageInspector):
    ids = {attrs["id"] for _, attrs in page.tags if attrs.get("id")}
    labels = {attrs.get("for") for tag, attrs in page.tags if tag == "label"}
    errors = {
        attrs["data-error-for"]: attrs["id"]
        for _, attrs in page.tags
        if attrs.get("data-error-for")
    }
    fields = {
        attrs["name"]: attrs
        for tag, attrs in page.tags
        if tag in {"input", "select"} and attrs.get("name") in page.form_fields["monitor-form"]
    }

    switches = {"verify_tls", "follow_redirects"}
    assert set(errors) == set(fields) - switches
    for name, error_id in errors.items():
        described = (fields[name].get("aria-describedby") or "").split()
        assert error_id in described, name
        assert set(described) <= ids, name
        assert fields[name]["id"] in labels, name
    for name in ("name", "url", "expected_status_codes"):
        assert fields[name]["spellcheck"] == "false"


def test_the_form_limits_are_the_api_limits_and_accept_a_stored_timeout(page: PageInspector):
    inputs = {attrs.get("name"): attrs for tag, attrs in page.tags if tag == "input"}

    # `step="0.1"` refused a stored 2.25 before the API could accept it.
    assert inputs["timeout_seconds"]["step"] == "any"
    schema = MonitorCreate.model_json_schema()
    for name in ("failure_threshold", "recovery_threshold", "reopen_cooldown_seconds"):
        field = schema["properties"][name]
        # A `type` alias is a shared definition in the schema.
        limits = schema["$defs"][field["$ref"].rsplit("/", 1)[1]] if "$ref" in field else field
        assert int(inputs[name]["min"] or "") == limits["minimum"], name
        assert int(inputs[name]["max"] or "") == limits["maximum"], name
        assert int(inputs[name]["value"] or "") == field["default"], name


def test_the_heartbeat_shows_failures_by_shape_and_works_from_the_keyboard(page: PageInspector):
    css = stylesheet()
    strip = function_body(page.script, "function heartbeat(monitor) {")
    keys = function_body(page.script, "function beatKey(event) {")

    height = int(re.findall(r"\n\.tick \{[^}]*height: (\d+)px", css)[0])
    failed = css.split('\n.tick[data-outcome="failure"]', 1)[1].split("}", 1)[0]
    assert int(re.findall(r"height: (\d+)px", failed)[0]) > height
    assert "linear-gradient(" in failed  # broken in two
    assert 'tabindex: "0", role: "slider"' in strip
    for key in ("ArrowLeft", "ArrowRight", "Home", "End", "Escape"):
        assert key in keys


def test_checks_that_failed_to_load_never_read_as_no_checks(page: PageInspector):
    strip = function_body(page.script, "function heartbeat(monitor) {")

    assert strip.index("if (!recent)") < strip.index('"No checks yet"')
    assert '"Checks not loaded"' in strip.split("if (!recent)", 1)[1].split("\n", 1)[0]
    drawer = page.script.split("function checksRow(", 1)[1].split("\n  }\n", 1)[0]
    assert drawer.index("if (data.error)") < drawer.index('"No checks yet:')
    assert "Could not load recent checks: ${data.error}" in drawer


def test_every_overview_page_belongs_to_the_session_and_window_that_asked(page: PageInspector):
    fetch = function_body(page.script, "async function fetchOverview(windowName) {")
    loop = fetch.split("for (let offset = 0; ; offset += PAGE_LIMIT) {", 1)[1]

    # Each request is signed with the current session, so page 2 of an ended one never starts.
    assert fetch.index("const session = state.session;") < fetch.index("for (")
    assert (
        loop.index('await api("GET", "api/v1/overview"')
        < loop.index("if (session !== state.session) return [];")
        < loop.index("items.set(item.monitor.id, item)")
        < loop.index("offset + page.items.length >= page.total")
    )
    assert "state.window" not in fetch
    assert "page.items.length === 0 ||" in loop  # monitors deleted meanwhile cannot loop it


def test_the_rows_read_only_what_the_overview_sends(page: PageInspector):
    script = page.script
    readers = [
        "function heartbeat(monitor) {",
        "function showRunTip(run, x, y) {",
        "function runSummary(run) {",
        "function latestCheck(monitor) {",
        "function statusBadge(monitor) {",
        "function statusTitle(monitor) {",
        "function lastCheckCell(monitor) {",
        "function renderMonitors(monitors, uptimes) {",
    ]
    bodies = "".join(function_body(script, signature) for signature in readers)

    # A run's error text exists only in the drawer, which reads the full probe runs.
    assert "error_message" not in bodies
    assert "run.error_message" in script.split("function checksRow(", 1)[1].split("\n  }\n", 1)[0]
    assert script.count("run.error_message") == 1
    read = set(re.findall(r"\brun\.(\w+)", bodies))
    assert {"outcome", "started_at", "status_code", "error_type"} <= read
    assert read <= set(OverviewRun.model_fields)
    assert set(re.findall(r"\buptime\.(\w+)", bodies)) <= set(OverviewUptime.model_fields)


def test_an_interrupted_audit_shows_its_message_in_full_and_a_late_result_replaces_it(
    page: PageInspector,
):
    view = function_body(page.script, "function findingsView(report) {")
    render = page.script.split("function renderReports(", 1)[1].split("\n  }\n", 1)[0]
    css = stylesheet()

    # The message comes first in the opened report, as wrapping text, not only as a tooltip.
    assert view.index("text: `Error: ${report.error_message}`") < view.index("findings-meta")
    [note] = re.findall(r"^\.drawer-note \{([^}]*)\}", css, re.MULTILINE)
    for clipping in ("nowrap", "ellipsis", "overflow", "line-clamp"):
        assert clipping not in note
    # Findings kept from before the audit changed status are read again (§12.1).
    assert "if (kept && kept.status !== report.status) state.reports.delete(report.id);" in render


def test_a_timeout_spike_never_flattens_normal_latency(page: PageInspector):
    scale = function_body(page.script, "function chartScale(runs, successes) {")
    panel = function_body(page.script, "function latencyPanel(runs) {")
    chart = function_body(page.script, "function latencyChart(runs, p95, scale) {")

    # The axis follows the ordinary checks; what it cuts is counted and keeps its real value.
    assert "durations.filter((value) => value <= median * 4)" in scale
    assert "clipped: durations.filter((value) => value > top).length" in scale
    assert "above ${millis(scale.top)}, off scale`" in panel
    assert "const { top, slowest, clipped } = scale;" in chart
    assert "text: millis(slowest)" in chart
    assert "showRunTip(point.run" in chart


def test_p95_leads_and_slow_figures_stay_calm(page: PageInspector):
    css = stylesheet()
    cell = function_body(page.script, "function latencyCell(name, value) {")

    assert '"data-lead": name === "p95"' in cell
    assert 'name !== "p50" && value >= SLOW_MS' in cell
    slow = re.findall(r"\.latency\[data-slow\][^{]*\{[^}]*\}", css)
    assert slow
    assert not any("critical" in rule for rule in slow)


def test_incidents_show_their_duration_and_no_severity_once_resolved(page: PageInspector):
    rendered = dashboard.render_dashboard("n")
    head = rendered.split('id="incidents-table"', 1)[1].split("</thead>", 1)[0]
    body = function_body(page.script, "function renderIncidents(page, openTotal) {")

    assert ">Duration</th>" in head
    assert "duration(incident.opened_at, incident.resolved_at)" in body
    assert "const INCIDENT_COLUMNS = 9;" in page.script
    assert head.count("<th ") == 9
    assert "OK" not in function_body(page.script, "function incidentSeverity(incident) {")
    assert "Resolved: no current severity" in body


def test_the_incident_list_says_what_it_leaves_out(page: PageInspector):
    coverage = function_body(page.script, "function renderIncidentCoverage(page, openMissing) {")
    body = function_body(page.script, "function renderIncidents(page, openTotal) {")

    assert "const INCIDENT_LIMIT = 25;" in page.script
    assert "node.hidden = page.total <= page.items.length;" in coverage
    assert 'Showing ${page.items.length} of ${plural(page.total, "incident")}.' in coverage
    # Acknowledgements are known for the loaded rows only.
    assert '`${acked} acked${partial ? " in list" : ""}`' in body


def test_units_are_joined_by_one_convention(page: PageInspector):
    script = page.script

    assert 'const NBSP = "\\u00a0";' in script
    assert ".toFixed(2)}%`" in script
    assert "}${NBSP}ms`" in script
    for unit in "smhd":
        assert f"}}{unit}${{NBSP}}ago`" in function_body(script, "function ago(iso) {")
    assert "(s)" not in "".join(re.findall(r"`[^`]*`", script))
    assert '"\u2013"' not in script  # an empty value is an em dash everywhere


def test_the_connection_menu_holds_what_only_matters_once_connected(page: PageInspector):
    rendered = dashboard.render_dashboard("n")
    menu = rendered.split('id="connection-menu"', 1)[1].split("</form>", 1)[0]

    assert 'id="remember-token"' in menu
    assert 'id="disconnect-button"' in menu
    [toggle] = [attrs for _, attrs in page.tags if attrs.get("id") == "connection-toggle"]
    assert toggle["aria-expanded"] == "false"
    assert toggle["aria-controls"] == "connection-menu"


def assert_page_basics(page: PageInspector, css: str, tokens: dict[str, tuple[str, str]]) -> None:
    """What both pages share: skip link, theme colour, header scopes and focus rings."""
    links = [attrs for tag, attrs in page.tags if tag == "a"]
    assert links[0]["class"] == "skip-link"
    assert links[0]["href"] == "#main"
    [main] = [attrs for tag, attrs in page.tags if tag == "main"]
    assert (main["id"], main["tabindex"]) == ("main", "-1")
    colors = [attrs["content"] for _, attrs in page.tags if attrs.get("name") == "theme-color"]
    assert colors == list(tokens["--panel"])
    assert all(attrs.get("scope") == "col" for tag, attrs in page.tags if tag == "th")
    assert "touch-action: manipulation;" in css
    assert "@media (forced-colors: active) {" in css
    # An outline survives forced colours, a box-shadow does not.
    focus = re.findall(r"\n([^\n{]*:focus-visible[^{]*)\{([^}]*)\}", css)
    assert any("outline: 2px solid" in rule for _, rule in focus)
    weak = [selector for selector, rule in focus if re.search(r"outline: (1px|none|0)", rule)]
    # The token input leaves the ring to the box around it and its Connect button.
    assert weak in ([], ['.token-entry input[type="password"]:focus-visible '])
    if weak:
        ring = re.findall(r"\n\.token-entry:(?:has|focus-within)[^{]*\{([^}]*)\}", css)
        assert any("outline: 2px solid" in rule for rule in ring)


def test_the_dashboard_has_the_page_basics(page: PageInspector):
    css = stylesheet()

    assert_page_basics(page, css, color_tokens(css))
    assert "overscroll-behavior: contain;" in css


def test_wide_tables_say_that_they_scroll(page: PageInspector):
    cues = [attrs for _, attrs in page.tags if "scroll-cue" in (attrs.get("class") or "")]
    tables = [attrs for _, attrs in page.tags if "stack" in (attrs.get("class") or "").split()]

    assert len(cues) == len(tables) == 4
    assert "function updateScrollCue(wrap) {" in page.script
