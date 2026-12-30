"""Tests for the audit routes, ARCHITECTURE §10 rows 16-18: each success and each listed error.

The upload is streamed (§12.1): the 413 tests feed the body from a generator that counts the
chunks the server pulls, so they prove the server stops reading early instead of buffering it.
The 401 column of every row is covered in ``tests/api/test_deps.py``.
"""

import json
import uuid
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from tests.api.conftest import assert_problem, running_client
from tests.conftest import FROZEN_START, FrozenClock

from pulseops.api.app import create_app
from pulseops.api.uploads import MULTIPART_OVERHEAD_BYTES
from pulseops.core.config import Settings
from pulseops.db.models import AuditReport

type SessionFactory = async_sessionmaker[AsyncSession]

REPORTS = "/api/v1/audit-reports"
MONITORS = "/api/v1/monitors"
MISSING_ID = uuid.UUID("00000000-0000-4000-8000-000000000000")
FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "logs"
APP_JSONL = (FIXTURES / "app.jsonl").read_bytes()
NGINX_LOG = (FIXTURES / "nginx_combined.log").read_bytes()
SMALL_CAP = 4096
CHUNK = 1024
BOUNDARY = "pulseops-test-boundary"


async def upload(
    client: httpx.AsyncClient,
    data: bytes,
    *,
    log_format: str = "jsonl",
    filename: str = "app.jsonl",
    **fields: str,
) -> httpx.Response:
    """POST ``data`` as the ``file`` part, with ``log_format`` and any extra form ``fields``."""
    return await client.post(
        REPORTS,
        data={"log_format": log_format, **fields},
        files={"file": (filename, data, "application/octet-stream")},
    )


async def count_reports(session_factory: SessionFactory) -> int:
    async with session_factory() as session:
        return (await session.execute(select(func.count()).select_from(AuditReport))).scalar_one()


async def add_monitor(client: httpx.AsyncClient, name: str = "payments-api") -> str:
    response = await client.post(
        MONITORS, json={"name": name, "url": f"https://{name}.example.test/health"}
    )
    assert response.status_code == 201, response.text
    return str(response.json()["id"])


class StreamedUpload:
    """A hand-built multipart body whose file part streams ``chunks`` blocks of ``CHUNK`` bytes.

    ``sent`` counts how many file chunks the server has pulled so far.
    """

    def __init__(self, chunks: int) -> None:
        self.chunks = chunks
        self.sent = 0
        self.head = (
            f"--{BOUNDARY}\r\n"
            'Content-Disposition: form-data; name="log_format"\r\n\r\n'
            "jsonl\r\n"
            f"--{BOUNDARY}\r\n"
            'Content-Disposition: form-data; name="file"; filename="big.jsonl"\r\n'
            "Content-Type: application/octet-stream\r\n\r\n"
        ).encode()
        self.tail = f"\r\n--{BOUNDARY}--\r\n".encode()

    @property
    def length(self) -> int:
        return len(self.head) + self.chunks * CHUNK + len(self.tail)

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield self.head
        for _ in range(self.chunks):
            self.sent += 1
            yield b"x" * (CHUNK - 1) + b"\n"
        yield self.tail


def multipart_headers(**extra: str) -> dict[str, str]:
    return {"Content-Type": f"multipart/form-data; boundary={BOUNDARY}", **extra}


@pytest.fixture
def capped_app(settings: Settings, engine: AsyncEngine, frozen_clock: FrozenClock) -> FastAPI:
    """An app whose upload cap is ``SMALL_CAP`` bytes."""
    return create_app(
        settings.model_copy(update={"audit_max_upload_bytes": SMALL_CAP}), clock=frozen_clock
    )


@pytest.fixture
async def capped(capped_app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    async with running_client(capped_app) as client:
        yield client


# --- row 16: POST /audit-reports -----------------------------------------------------------


async def test_upload_returns_201_with_location_and_the_completed_report(
    client: httpx.AsyncClient,
):
    expected = json.loads((FIXTURES / "app.golden.json").read_text(encoding="utf-8"))

    response = await upload(client, APP_JSONL, filename="logs/app.jsonl")

    assert response.status_code == 201, response.text
    body = response.json()
    assert response.headers["Location"] == f"{REPORTS}/{body['id']}"
    assert body["status"] == "completed"
    assert body["source_name"] == "app.jsonl"
    assert body["source_bytes"] == len(APP_JSONL)
    assert body["log_format"] == "jsonl"
    assert body["monitor_id"] is None
    assert body["max_severity"] == "critical"
    assert body["summary"] == expected["summary"]
    assert body["findings"] == expected["findings"]
    fetched = await client.get(response.headers["Location"])
    assert fetched.json() == body


async def test_upload_audits_an_nginx_log_attached_to_a_monitor(client: httpx.AsyncClient):
    monitor_id = await add_monitor(client)

    response = await upload(
        client,
        NGINX_LOG,
        log_format="nginx_combined",
        filename="access.log",
        monitor_id=monitor_id,
    )

    assert response.status_code == 201, response.text
    body = response.json()
    assert (body["log_format"], body["monitor_id"]) == ("nginx_combined", monitor_id)


async def test_upload_with_an_unknown_monitor_returns_404_and_stores_nothing(
    client: httpx.AsyncClient, session_factory: SessionFactory
):
    response = await upload(client, APP_JSONL, monitor_id=str(MISSING_ID))

    assert_problem(response, 404, "monitor_not_found")
    assert await count_reports(session_factory) == 0


async def test_rejected_upload_returns_422_audit_rejected_with_the_report_id(
    client: httpx.AsyncClient,
):
    garbage = b"".join(b"not json %d\n" % i for i in range(20))

    response = await upload(client, garbage)

    body = assert_problem(response, 422, "audit_rejected")
    report = await client.get(f"{REPORTS}/{body['report_id']}")
    assert report.status_code == 200
    assert report.json()["status"] == "failed"
    assert report.json()["lines_rejected"] == 20


async def test_upload_exactly_at_the_cap_is_accepted(capped: httpx.AsyncClient):
    line = b'{"ts": "2026-12-01T10:00:00Z", "status": 200}\n'
    data = (line * (SMALL_CAP // len(line))).ljust(SMALL_CAP, b" ")  # a final blank line

    response = await upload(capped, data)

    assert response.status_code == 201, response.text
    assert response.json()["source_bytes"] == SMALL_CAP


async def test_file_one_byte_over_the_cap_returns_413(
    capped: httpx.AsyncClient, session_factory: SessionFactory
):
    response = await upload(capped, b"x" * (SMALL_CAP + 1))

    assert_problem(response, 413, "payload_too_large")
    assert await count_reports(session_factory) == 0


async def test_oversized_declared_content_length_returns_413_before_reading_the_body(
    capped: httpx.AsyncClient, session_factory: SessionFactory
):
    body = StreamedUpload(chunks=1000)

    response = await capped.post(
        REPORTS, content=body, headers=multipart_headers(**{"Content-Length": str(body.length)})
    )

    assert_problem(response, 413, "payload_too_large")
    assert body.sent == 0
    assert await count_reports(session_factory) == 0


async def test_oversized_streamed_upload_returns_413_mid_stream(
    capped: httpx.AsyncClient, session_factory: SessionFactory
):
    body = StreamedUpload(chunks=1000)  # ~1 MB against a 4 KiB cap, sent chunked

    response = await capped.post(REPORTS, content=body, headers=multipart_headers())

    assert_problem(response, 413, "payload_too_large")
    # The server stopped once the cap plus the framing allowance was passed: it never pulled
    # (let alone buffered) the rest of the body.
    assert body.sent <= (SMALL_CAP + MULTIPART_OVERHEAD_BYTES) // CHUNK + 1
    assert body.sent < body.chunks
    assert await count_reports(session_factory) == 0


async def test_streamed_upload_within_the_cap_is_accepted(capped: httpx.AsyncClient):
    body = StreamedUpload(chunks=2)

    response = await capped.post(REPORTS, content=body, headers=multipart_headers())

    # Every line is junk, so the audit is rejected: the point is that the stream was read.
    assert_problem(response, 422, "audit_rejected")
    assert body.sent == body.chunks


@pytest.mark.parametrize(
    ("form", "files", "loc", "type_"),
    [
        pytest.param({"log_format": "jsonl"}, None, ["body", "file"], "missing", id="no-file"),
        pytest.param(
            {"log_format": "jsonl", "file": "inline text"},
            None,
            ["body", "file"],
            "file_expected",
            id="file-as-text",
        ),
        pytest.param({}, "app.jsonl", ["body", "log_format"], "missing", id="no-format"),
        pytest.param(
            {"log_format": "syslog"}, "app.jsonl", ["body", "log_format"], "enum", id="bad-format"
        ),
        pytest.param(
            {"log_format": "jsonl", "monitor_id": "nope"},
            "app.jsonl",
            ["body", "monitor_id"],
            "uuid_parsing",
            id="bad-monitor-id",
        ),
        pytest.param(
            {"log_format": "jsonl", "colour": "blue"},
            "app.jsonl",
            ["body", "colour"],
            "extra_forbidden",
            id="unknown-field",
        ),
    ],
)
async def test_invalid_upload_form_returns_422_validation_error(
    client: httpx.AsyncClient,
    session_factory: SessionFactory,
    form: dict[str, str],
    files: str | None,
    loc: list[str],
    type_: str,
):
    # Without a file part httpx sends the form url-encoded; the upload parser reads both.
    response = await client.post(
        REPORTS, data=form, files={"file": (files, APP_JSONL)} if files else None
    )

    body = assert_problem(response, 422, "validation_error")
    assert {"loc": loc, "type": type_} in [
        {"loc": issue["loc"], "type": issue["type"]} for issue in body["errors"]
    ]
    assert await count_reports(session_factory) == 0


async def test_non_multipart_upload_returns_422_validation_error(client: httpx.AsyncClient):
    response = await client.post(REPORTS, json={"log_format": "jsonl"})

    body = assert_problem(response, 422, "validation_error")
    locs = [issue["loc"] for issue in body["errors"]]
    assert ["body", "file"] in locs
    assert ["body", "log_format"] in locs


async def test_upload_without_a_file_name_returns_422(client: httpx.AsyncClient):
    response = await upload(client, APP_JSONL, filename="logs/")

    assert_problem(response, 422, "validation_error")


# --- row 17: GET /audit-reports ------------------------------------------------------------


@pytest.fixture
async def two_reports(client: httpx.AsyncClient, frozen_clock: FrozenClock) -> dict[str, Any]:
    """An nginx report (max severity warning, on a monitor), then a jsonl one (critical)."""
    monitor_id = await add_monitor(client)
    nginx = await upload(
        client, NGINX_LOG, log_format="nginx_combined", filename="a.log", monitor_id=monitor_id
    )
    frozen_clock.advance(60)
    app = await upload(client, APP_JSONL)
    assert nginx.json()["max_severity"] == "warning"
    assert app.json()["max_severity"] == "critical"
    return {"monitor_id": monitor_id, "nginx": nginx.json()["id"], "app": app.json()["id"]}


async def test_list_is_newest_first_without_summary_or_findings(
    client: httpx.AsyncClient, two_reports: dict[str, Any]
):
    response = await client.get(REPORTS)

    assert response.status_code == 200
    body = response.json()
    assert (body["total"], body["limit"], body["offset"]) == (2, 50, 0)
    assert [item["id"] for item in body["items"]] == [two_reports["app"], two_reports["nginx"]]
    assert all("summary" not in item and "findings" not in item for item in body["items"])


async def test_list_filters_by_min_severity_and_monitor_and_pages(
    client: httpx.AsyncClient, two_reports: dict[str, Any]
):
    critical = await client.get(REPORTS, params={"min_severity": "critical"})
    warning = await client.get(REPORTS, params={"min_severity": "warning"})
    by_monitor = await client.get(REPORTS, params={"monitor_id": two_reports["monitor_id"]})
    paged = await client.get(REPORTS, params={"limit": 1, "offset": 1})

    assert [item["id"] for item in critical.json()["items"]] == [two_reports["app"]]
    assert warning.json()["total"] == 2
    assert [item["id"] for item in by_monitor.json()["items"]] == [two_reports["nginx"]]
    assert paged.json()["total"] == 2
    assert [item["id"] for item in paged.json()["items"]] == [two_reports["nginx"]]


async def test_list_filters_by_status_and_combines_it_with_the_other_filters(
    client: httpx.AsyncClient, two_reports: dict[str, Any]
):
    rejected = await upload(client, b"not json\n" * 10, filename="broken.jsonl")
    failed_id = assert_problem(rejected, 422, "audit_rejected")["report_id"]

    failed = await client.get(REPORTS, params={"status": "failed", "limit": 1})
    completed = await client.get(REPORTS, params={"status": "completed"})
    running = await client.get(REPORTS, params={"status": "running"})
    both = await client.get(REPORTS, params={"status": "completed", "min_severity": "critical"})
    neither = await client.get(REPORTS, params={"status": "failed", "min_severity": "warning"})

    assert failed.json()["total"] == 1
    assert [(item["id"], item["status"]) for item in failed.json()["items"]] == [
        (failed_id, "failed")
    ]
    assert completed.json()["total"] == 2
    assert (running.json()["total"], running.json()["items"]) == (0, [])
    assert [item["id"] for item in both.json()["items"]] == [two_reports["app"]]
    assert neither.json()["total"] == 0


@pytest.mark.parametrize(
    "params",
    [
        {"min_severity": "fatal"},
        {"status": "broken"},
        {"status": "FAILED"},
        {"status": ""},
        {"monitor_id": "x"},
        {"limit": 201},
        {"offset": -1},
    ],
)
async def test_list_with_an_invalid_query_returns_422(
    client: httpx.AsyncClient, params: dict[str, object]
):
    response = await client.get(REPORTS, params=params)

    body = assert_problem(response, 422, "validation_error")
    [issue] = body["errors"]
    assert issue["loc"] == ["query", next(iter(params))]


# --- row 18: GET /audit-reports/{id} -------------------------------------------------------


async def test_get_returns_the_full_report(client: httpx.AsyncClient):
    created = (await upload(client, APP_JSONL)).json()

    response = await client.get(f"{REPORTS}/{created['id']}")

    assert response.status_code == 200
    body = response.json()
    assert body == created
    assert body["summary"]
    assert body["findings"]
    assert body["created_at"].startswith(FROZEN_START.date().isoformat())


async def test_get_an_unknown_report_returns_404(client: httpx.AsyncClient):
    response = await client.get(f"{REPORTS}/{MISSING_ID}")

    assert_problem(response, 404, "audit_report_not_found")
