"""``AuditService``: persisted runs, rejection, size cap, basename, list and get (ARCHITECTURE §12)."""

import asyncio
import io
import json
import threading
import uuid
from collections.abc import Iterator
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from tests.conftest import FROZEN_START, FrozenClock

from pulseops.audit import engine
from pulseops.core.config import Settings
from pulseops.core.errors import (
    AuditRejectedError,
    DomainValidationError,
    NotFoundError,
    PayloadTooLargeError,
)
from pulseops.db.models import AuditReport, Monitor
from pulseops.domain.enums import AuditStatus, LogFormat, Severity
from pulseops.schemas.audits import AuditReportRead
from pulseops.services.audits import (
    CHUNK_BYTES,
    INTERRUPTED_AFTER,
    INTERRUPTED_MESSAGE,
    AuditService,
    severities_at_least,
    source_basename,
)

type SessionFactory = async_sessionmaker[AsyncSession]

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "logs"
GOLDEN_CASES = [
    pytest.param("nginx_combined.log", LogFormat.NGINX_COMBINED, "nginx_combined.golden.json"),
    pytest.param("app.jsonl", LogFormat.JSONL, "app.golden.json"),
]
MAX_BYTES = 10 * 1024 * 1024


@pytest.fixture
def service(
    session_factory: SessionFactory, frozen_clock: FrozenClock, settings: Settings
) -> AuditService:
    return AuditService(session_factory, frozen_clock, settings)


def _jsonl(lines: int, *, status: int = 200) -> bytes:
    return b"".join(
        json.dumps({"ts": f"2026-12-01T10:{i % 60:02d}:00Z", "status": status}).encode() + b"\n"
        for i in range(lines)
    )


async def _run(
    service: AuditService,
    data: bytes,
    *,
    fmt: LogFormat = LogFormat.JSONL,
    name: str = "app.jsonl",
    max_bytes: int = MAX_BYTES,
    monitor_id: uuid.UUID | None = None,
) -> AuditReportRead:
    return await service.run_audit(
        io.BytesIO(data), name, fmt, monitor_id=monitor_id, max_bytes=max_bytes
    )


async def _reports(session_factory: SessionFactory) -> list[AuditReport]:
    async with session_factory() as session:
        result = await session.execute(select(AuditReport).order_by(AuditReport.created_at))
        return list(result.scalars().all())


async def _add_monitor(session_factory: SessionFactory, name: str = "payments-api") -> uuid.UUID:
    monitor = Monitor(
        name=name,
        url=f"https://{name}.example.test/health",
        created_at=FROZEN_START,
        updated_at=FROZEN_START,
    )
    async with session_factory() as session, session.begin():
        session.add(monitor)
    return monitor.id


def _events(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [record.event for record in caplog.records if hasattr(record, "event")]


# --- a completed run -------------------------------------------------------------------------


@pytest.mark.parametrize(("source", "fmt", "golden"), GOLDEN_CASES)
async def test_successful_run_persists_completed_report_matching_golden(
    service: AuditService,
    session_factory: SessionFactory,
    source: str,
    fmt: LogFormat,
    golden: str,
):
    data = (FIXTURES / source).read_bytes()
    expected = json.loads((FIXTURES / golden).read_text(encoding="utf-8"))
    outcome = engine.run([data], fmt, top_n=10, max_reject_ratio=0.2)

    result = await _run(service, data, fmt=fmt, name=source)

    [stored] = await _reports(session_factory)
    assert stored.id == result.id
    assert stored.status is AuditStatus.COMPLETED
    assert stored.source_name == source
    assert stored.log_format is fmt
    assert stored.source_sha256 == outcome.source_sha256
    assert stored.source_bytes == len(data)
    assert (stored.lines_total, stored.lines_parsed, stored.lines_rejected) == (
        outcome.lines_total,
        outcome.lines_parsed,
        outcome.lines_rejected,
    )
    assert stored.window_start == outcome.window_start
    assert stored.window_end == outcome.window_end
    assert stored.max_severity is outcome.max_severity
    assert stored.max_severity is not Severity.NONE
    assert stored.summary == expected["summary"]
    assert stored.findings == expected["findings"]
    assert stored.error_message is None
    assert stored.created_at == FROZEN_START
    assert stored.completed_at == FROZEN_START
    assert [f.model_dump(mode="json") for f in result.findings] == expected["findings"]


async def test_completed_run_logs_audit_completed(
    service: AuditService, caplog: pytest.LogCaptureFixture
):
    caplog.set_level("INFO", logger="pulseops.services.audits")

    await _run(service, _jsonl(3))

    assert _events(caplog) == ["audit.completed"]


async def test_run_attaches_the_report_to_a_monitor(
    service: AuditService, session_factory: SessionFactory
):
    monitor_id = await _add_monitor(session_factory)

    result = await _run(service, _jsonl(3), monitor_id=monitor_id)

    assert result.monitor_id == monitor_id
    assert (await service.get(result.id)).monitor_id == monitor_id


async def test_unknown_monitor_raises_not_found_and_stores_nothing(
    service: AuditService, session_factory: SessionFactory
):
    with pytest.raises(NotFoundError) as caught:
        await _run(service, _jsonl(3), monitor_id=uuid.uuid4())

    assert caught.value.code == "monitor_not_found"
    assert await _reports(session_factory) == []


# --- a rejected run --------------------------------------------------------------------------


async def test_rejected_run_persists_failed_report_and_raises_with_its_id(
    service: AuditService, session_factory: SessionFactory, caplog: pytest.LogCaptureFixture
):
    caplog.set_level("INFO", logger="pulseops.services.audits")
    data = _jsonl(2) + b"not json\n" * 3  # 3 of 5 rejected: 60 % > 20 %

    with pytest.raises(AuditRejectedError) as caught:
        await _run(service, data)

    [stored] = await _reports(session_factory)
    assert caught.value.report_id == stored.id
    assert caught.value.exit_code == 7
    assert stored.status is AuditStatus.FAILED
    assert stored.error_message == caught.value.detail
    assert "3 of 5 lines failed to parse" in stored.error_message
    assert str(stored.id) in stored.error_message
    assert (stored.lines_total, stored.lines_parsed, stored.lines_rejected) == (5, 2, 3)
    assert stored.source_bytes == len(data)
    assert len(stored.source_sha256) == 64
    # The analysis of a rejected log is not trusted, so none is stored.
    assert stored.findings == []
    assert stored.summary == {}
    assert stored.max_severity is Severity.NONE
    assert stored.completed_at == FROZEN_START
    assert _events(caplog) == ["audit.rejected"]


async def test_reject_ratio_comes_from_the_settings(
    session_factory: SessionFactory, frozen_clock: FrozenClock, settings: Settings
):
    lenient = AuditService(
        session_factory, frozen_clock, settings.model_copy(update={"audit_max_reject_ratio": 0.7})
    )

    result = await _run(lenient, _jsonl(2) + b"not json\n" * 3)

    assert result.status is AuditStatus.COMPLETED


# --- an oversized source ---------------------------------------------------------------------


class CountingReader(io.BytesIO):
    """A ``BytesIO`` that records how many bytes the service has read from it."""

    def __init__(self, data: bytes) -> None:
        super().__init__(data)
        self.bytes_read = 0

    def read(self, size: int | None = -1, /) -> bytes:
        chunk = super().read(size)
        self.bytes_read += len(chunk)
        return chunk


async def test_oversized_input_raises_before_parsing_completes(
    service: AuditService, session_factory: SessionFactory, caplog: pytest.LogCaptureFixture
):
    caplog.set_level("INFO", logger="pulseops.services.audits")
    data = _jsonl(20_000)  # about 900 KiB
    source = CountingReader(data)
    max_bytes = 2 * CHUNK_BYTES

    with pytest.raises(PayloadTooLargeError) as caught:
        await service.run_audit(source, "big.jsonl", LogFormat.JSONL, max_bytes=max_bytes)

    # Reading stopped at the first chunk past the cap, far short of the whole source.
    assert source.bytes_read == 3 * CHUNK_BYTES < len(data)
    [stored] = await _reports(session_factory)
    assert stored.status is AuditStatus.FAILED
    assert stored.error_message == caught.value.detail
    assert stored.lines_total == 0
    assert not [r for r in await _reports(session_factory) if r.status is AuditStatus.COMPLETED]
    assert _events(caplog) == ["audit.failed"]


async def test_input_exactly_at_the_cap_is_accepted(service: AuditService):
    data = _jsonl(10)

    result = await _run(service, data, max_bytes=len(data))

    assert result.status is AuditStatus.COMPLETED
    assert result.source_bytes == len(data)


async def test_span_over_seven_days_marks_the_report_failed(
    service: AuditService, session_factory: SessionFactory
):
    data = (
        b'{"ts": "2026-12-01T00:00:00Z", "status": 200}\n'
        b'{"ts": "2026-12-09T00:00:00Z", "status": 200}\n'
    )

    with pytest.raises(DomainValidationError) as caught:
        await _run(service, data)

    [stored] = await _reports(session_factory)
    assert stored.status is AuditStatus.FAILED
    assert stored.error_message == caught.value.detail


# --- source name -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "given",
    ["/var/log/nginx/access.log", r"C:\logs\nginx\access.log", "logs/access.log", "access.log"],
)
async def test_source_name_is_stored_as_the_basename(
    service: AuditService, session_factory: SessionFactory, given: str
):
    result = await _run(service, _jsonl(1), name=given)

    [stored] = await _reports(session_factory)
    assert stored.source_name == result.source_name == "access.log"


@pytest.mark.parametrize("given", ["", "  ", "/var/log/", "C:\\"])
def test_source_name_without_a_file_name_is_invalid(given: str):
    with pytest.raises(DomainValidationError):
        source_basename(given)


def test_long_source_name_is_truncated_to_the_column_width():
    assert source_basename("x" * 300) == "x" * 255


# --- the event loop --------------------------------------------------------------------------


class GatedReader(io.BytesIO):
    """A ``BytesIO`` whose first ``read`` blocks its thread until ``gate`` is set."""

    def __init__(self, data: bytes, gate: threading.Event) -> None:
        super().__init__(data)
        self.gate = gate
        self.started = threading.Event()
        self.gate_opened: bool | None = None

    def read(self, size: int | None = -1, /) -> bytes:
        if self.gate_opened is None:
            self.started.set()
            # Bounded, so a regression fails the test instead of hanging it.
            self.gate_opened = self.gate.wait(timeout=5)
        return super().read(size)


async def test_event_loop_keeps_running_during_a_large_audit(service: AuditService):
    gate = threading.Event()
    source = GatedReader(_jsonl(10_000), gate)
    ticks = 0  # counted only once the engine has started reading the source
    done = False

    async def ticker() -> None:
        nonlocal ticks
        while not done:
            if source.started.is_set():
                ticks += 1
                if ticks == 100:
                    # Reachable only if the engine's blocked read leaves the event loop free.
                    gate.set()
            await asyncio.sleep(0)

    ticking = asyncio.create_task(ticker())
    try:
        result = await service.run_audit(source, "big.jsonl", LogFormat.JSONL, max_bytes=MAX_BYTES)
    finally:
        done = True
        await ticking

    assert source.gate_opened is True
    assert ticks > 100
    assert result.lines_parsed == 10_000


async def test_report_is_running_while_the_engine_works(service: AuditService):
    gate = threading.Event()
    source = GatedReader(_jsonl(5), gate)
    task = asyncio.create_task(
        service.run_audit(source, "app.jsonl", LogFormat.JSONL, max_bytes=MAX_BYTES)
    )
    try:
        assert await asyncio.to_thread(source.started.wait, 5)
        page = await service.list()
        assert [item.status for item in page.items] == [AuditStatus.RUNNING]
        running = page.items[0]
        assert (running.source_sha256, running.source_bytes, running.completed_at) == ("", 0, None)
    finally:
        gate.set()
    result = await task

    assert result.id == running.id
    assert result.status is AuditStatus.COMPLETED


# --- interrupted runs (§12.1) ----------------------------------------------------------------


async def _add_report(
    session_factory: SessionFactory, created_at: datetime, status: AuditStatus
) -> uuid.UUID:
    report = AuditReport(
        source_name="app.jsonl",
        source_sha256="",
        source_bytes=0,
        log_format=LogFormat.JSONL,
        status=status,
        created_at=created_at,
    )
    async with session_factory() as session, session.begin():
        session.add(report)
    return report.id


@pytest.fixture
def statements(engine: AsyncEngine) -> Iterator[list[str]]:
    """Every SQL statement the engine runs."""
    seen: list[str] = []

    def record(*args: object) -> None:
        seen.append(str(args[2]))

    event.listen(engine.sync_engine, "before_cursor_execute", record)
    yield seen
    event.remove(engine.sync_engine, "before_cursor_execute", record)


async def test_only_reports_running_for_over_fifteen_minutes_are_marked_interrupted(
    service: AuditService,
    session_factory: SessionFactory,
    caplog: pytest.LogCaptureFixture,
    statements: list[str],
):
    cutoff = FROZEN_START - INTERRUPTED_AFTER
    stale = await _add_report(session_factory, cutoff - timedelta(seconds=1), AuditStatus.RUNNING)
    at_cutoff = await _add_report(session_factory, cutoff, AuditStatus.RUNNING)
    old = cutoff - timedelta(days=1)
    completed = await _add_report(session_factory, old, AuditStatus.COMPLETED)
    failed = await _add_report(session_factory, old, AuditStatus.FAILED)
    statements.clear()

    assert await service.fail_interrupted() == 1

    assert len(statements) == 1  # one conditional UPDATE, nothing read first
    reports = {report.id: report for report in await _reports(session_factory)}
    assert reports[stale].status is AuditStatus.FAILED
    assert reports[stale].completed_at == FROZEN_START
    assert reports[stale].error_message == INTERRUPTED_MESSAGE
    assert INTERRUPTED_MESSAGE == (
        "Interrupted: no result was recorded within 15 minutes of the start, so the audit was "
        "marked as failed. The process running it stopped, or could not save the result."
    )
    assert reports[at_cutoff].status is AuditStatus.RUNNING
    assert reports[completed].status is AuditStatus.COMPLETED
    assert (reports[failed].error_message, reports[failed].completed_at) == (None, None)
    [record] = [r for r in caplog.records if getattr(r, "event", None) == "audit.interrupted"]
    assert record.levelname == "WARNING"
    assert record.pulseops_fields == {"reports": 1, "after_seconds": 900}


async def test_a_sweep_without_interrupted_audits_logs_nothing(
    service: AuditService, caplog: pytest.LogCaptureFixture
):
    assert await service.fail_interrupted() == 0
    assert "audit.interrupted" not in _events(caplog)


async def _swept_mid_run(
    service: AuditService,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    data: bytes,
) -> tuple[asyncio.Task[AuditReportRead], threading.Event]:
    """A run whose report was marked interrupted while its engine still works."""
    gate = threading.Event()
    source = GatedReader(data, gate)
    task = asyncio.create_task(
        service.run_audit(source, "app.jsonl", LogFormat.JSONL, max_bytes=MAX_BYTES)
    )
    assert await asyncio.to_thread(source.started.wait, 5)
    frozen_clock.advance(INTERRUPTED_AFTER.total_seconds() + 1)
    assert await service.fail_interrupted() == 1
    [swept] = await _reports(session_factory)
    assert (swept.status, swept.error_message) == (AuditStatus.FAILED, INTERRUPTED_MESSAGE)
    frozen_clock.advance(60)
    return task, gate


async def test_a_late_result_replaces_the_interrupted_mark(
    service: AuditService, session_factory: SessionFactory, frozen_clock: FrozenClock
):
    task, gate = await _swept_mid_run(service, session_factory, frozen_clock, _jsonl(5))
    gate.set()
    result = await task

    assert (result.status, result.error_message) == (AuditStatus.COMPLETED, None)
    [stored] = await _reports(session_factory)
    assert stored.status is AuditStatus.COMPLETED
    assert stored.error_message is None
    assert stored.completed_at == frozen_clock.now()
    assert stored.lines_parsed == 5


async def test_a_late_rejection_replaces_the_interrupted_mark_with_its_own_reason(
    service: AuditService, session_factory: SessionFactory, frozen_clock: FrozenClock
):
    task, gate = await _swept_mid_run(service, session_factory, frozen_clock, b"not json\n" * 5)
    gate.set()
    with pytest.raises(AuditRejectedError):
        await task

    [stored] = await _reports(session_factory)
    assert stored.status is AuditStatus.FAILED
    assert stored.error_message
    assert "Interrupted" not in stored.error_message
    assert stored.completed_at == frozen_clock.now()


async def test_a_completed_run_always_writes_the_error_message(
    service: AuditService, statements: list[str]
):
    """It must clear a mark committed after the row was read, which the ORM cannot know of."""
    await _run(service, _jsonl(3))

    [update] = [statement for statement in statements if statement.startswith("UPDATE")]
    assert "error_message=" in update.replace(" = ", "=")


# --- list and get ----------------------------------------------------------------------------


async def _seed(
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    severity: Severity,
    monitor_id: uuid.UUID | None = None,
) -> uuid.UUID:
    report = AuditReport(
        source_name="seed.log",
        source_sha256="0" * 64,
        source_bytes=1,
        log_format=LogFormat.JSONL,
        status=AuditStatus.COMPLETED,
        max_severity=severity,
        created_at=frozen_clock.advance(60),
        monitor_id=monitor_id,
    )
    async with session_factory() as session, session.begin():
        session.add(report)
    return report.id


async def test_min_severity_warning_filters_out_info_and_none(
    service: AuditService, session_factory: SessionFactory, frozen_clock: FrozenClock
):
    ids = {severity: await _seed(session_factory, frozen_clock, severity) for severity in Severity}

    page = await service.list(min_severity=Severity.WARNING)

    assert [item.id for item in page.items] == [ids[Severity.CRITICAL], ids[Severity.WARNING]]
    assert page.total == 2


async def test_list_is_newest_first_and_unfiltered_by_default(
    service: AuditService, session_factory: SessionFactory, frozen_clock: FrozenClock
):
    first = await _seed(session_factory, frozen_clock, Severity.NONE)
    second = await _seed(session_factory, frozen_clock, Severity.INFO)

    page = await service.list()

    assert [item.id for item in page.items] == [second, first]
    assert (page.total, page.limit, page.offset) == (2, 50, 0)


async def test_list_filters_by_monitor_and_pages(
    service: AuditService, session_factory: SessionFactory, frozen_clock: FrozenClock
):
    monitor_id = await _add_monitor(session_factory)
    await _seed(session_factory, frozen_clock, Severity.NONE)
    older = await _seed(session_factory, frozen_clock, Severity.NONE, monitor_id=monitor_id)
    await _seed(session_factory, frozen_clock, Severity.NONE, monitor_id=monitor_id)

    page = await service.list(monitor_id=monitor_id, limit=1, offset=1)

    assert [item.id for item in page.items] == [older]
    assert page.total == 2


@pytest.mark.parametrize(("limit", "offset"), [(0, 0), (201, 0), (1, -1)])
async def test_list_rejects_bad_paging(service: AuditService, limit: int, offset: int):
    with pytest.raises(DomainValidationError):
        await service.list(limit=limit, offset=offset)


async def test_get_unknown_report_raises_not_found(service: AuditService):
    with pytest.raises(NotFoundError) as caught:
        await service.get(uuid.uuid4())

    assert caught.value.code == "audit_report_not_found"


@pytest.mark.parametrize(
    ("minimum", "expected"),
    [
        (Severity.NONE, (Severity.NONE, Severity.INFO, Severity.WARNING, Severity.CRITICAL)),
        (Severity.INFO, (Severity.INFO, Severity.WARNING, Severity.CRITICAL)),
        (Severity.WARNING, (Severity.WARNING, Severity.CRITICAL)),
        (Severity.CRITICAL, (Severity.CRITICAL,)),
    ],
)
def test_severities_at_least(minimum: Severity, expected: tuple[Severity, ...]):
    assert severities_at_least(minimum) == expected
