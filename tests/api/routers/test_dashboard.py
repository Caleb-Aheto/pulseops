"""Tests for the web dashboard shell, ``GET /dashboard`` (ARCHITECTURE §10 row 19, §15, #38, #40).

The page is static HTML with an inline script; these tests check what the server controls:
the route, its auth stance, its security headers and nonce, and the safety and API contract
of the shipped markup and script.
"""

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
from pulseops.core.config import Settings
from pulseops.schemas.monitors import MonitorCreate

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
    assert f"v{__version__} dashboard" in response.text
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
        assert tag != "link" or attrs == {"rel": "icon", "href": "data:,"}, attrs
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


def test_local_storage_holds_only_the_token_and_only_when_remember_is_checked(
    page: PageInspector,
):
    script = page.script

    calls = LOCAL_STORAGE_CALL.findall(script)
    # Every access names the token key: nothing else is ever kept across browser restarts.
    assert set(calls) == {
        ("getItem", "TOKEN_KEY"),
        ("removeItem", "TOKEN_KEY"),
        ("setItem", "TOKEN_KEY, token"),
    }
    assert script.count("localStorage.") == len(calls)  # no access the regex missed
    # The token is written to localStorage only on the "remember" branch, and to
    # sessionStorage otherwise.
    assert "if (remember) localStorage.setItem(TOKEN_KEY, token);" in script
    assert "else sessionStorage.setItem(TOKEN_KEY, token);" in script
    assert script.count("localStorage.setItem(") == 1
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
    body = script.split("function deleteMonitor(monitor) {", 1)[1].split("\n  }\n", 1)[0]

    confirm_at = body.index("window.confirm(")
    assert body.index('api("DELETE", "api/v1/monitors/{monitor_id}"') > confirm_at
    assert "if (!window.confirm(question)) return" in body
    assert 'actionButton("Delete", () => deleteMonitor(monitor), "danger")' in script


def test_recent_checks_load_the_ten_latest_probe_runs(page: PageInspector):
    script = page.script

    assert "const RECENT_CHECKS = 10;" in script
    assert (
        'api("GET", "api/v1/monitors/{monitor_id}/probe-runs", {\n'
        "        params: { monitor_id: monitorId }, query: { limit: RECENT_CHECKS },"
    ) in script
    assert 'checksToggle.setAttribute("aria-expanded", String(checksOpen));' in script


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
    assert called >= {
        ("GET", "/readyz"),
        ("GET", "/api/v1/monitors"),
        ("POST", "/api/v1/monitors"),
        ("GET", "/api/v1/monitors/{monitor_id}/uptime"),
        ("GET", "/api/v1/monitors/{monitor_id}/probe-runs"),
        ("DELETE", "/api/v1/monitors/{monitor_id}"),
        ("POST", "/api/v1/monitors/{monitor_id}/probe"),
        ("POST", "/api/v1/monitors/{monitor_id}/pause"),
        ("POST", "/api/v1/monitors/{monitor_id}/resume"),
        ("GET", "/api/v1/incidents"),
        ("POST", "/api/v1/incidents/{incident_id}/acknowledge"),
        ("GET", "/api/v1/audit-reports"),
        ("GET", "/api/v1/audit-reports/{report_id}"),
        ("POST", "/api/v1/audit-reports"),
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
    assert page.form_fields["monitor-form"] == {
        "name",
        "url",
        "method",
        "interval_seconds",
        "timeout_seconds",
        "expected_status_codes",
        "keyword",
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
