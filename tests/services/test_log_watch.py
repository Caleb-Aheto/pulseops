"""Live log watching (ARCHITECTURE §12.5): config parsing, the tailer and the watcher loop.

Files are real files under ``tmp_path`` and audits run through the real ``AuditService`` on the
test database. The loop gets a fake ``sleep``, so no test waits for wall-clock time.
"""

import asyncio
import json
import logging
import os
import uuid
from collections.abc import Awaitable, Callable
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from tests.conftest import FrozenClock

from pulseops.audit.engine import MAX_LINE_BYTES
from pulseops.core.config import Settings
from pulseops.core.errors import ConfigurationError, DatabaseUnavailableError, NotFoundError
from pulseops.db.models import AuditReport
from pulseops.domain.enums import AlertEvent, AuditStatus, LogFormat, Severity, WatchStartMode
from pulseops.schemas.audits import AuditReportRead
from pulseops.schemas.monitors import MonitorCreate
from pulseops.services.alerts import Alert, AlertMonitor
from pulseops.services.audits import AuditService
from pulseops.services.log_watch import (
    MAX_PATH_KEY_LENGTH,
    MAX_PENDING_BYTES,
    MIN_READ_BYTES,
    FileIdentity,
    LogTailer,
    LogWatcher,
    SavedOffset,
    WatchSpec,
    WatchTarget,
    file_identity,
    parse_watch_paths,
    resolve_watch_targets,
    watch_path_key,
)
from pulseops.services.log_watch_offsets import LogWatchOffsetService
from pulseops.services.monitors import MonitorService

type SessionFactory = async_sessionmaker[AsyncSession]

LOGGER = "pulseops.services.log_watch"
MAX_BYTES = 10 * 1024 * 1024
NGINX_LINE = (
    b'203.0.113.7 - - [01/Dec/2026:10:00:00 +0000] "GET /health HTTP/1.1" 200 12 "-" "curl/8"\n'
)


def _jsonl(*statuses: int, minute: int = 0) -> bytes:
    return b"".join(
        json.dumps({"ts": f"2026-12-01T10:{minute:02d}:{i:02d}Z", "status": status}).encode()
        + b"\n"
        for i, status in enumerate(statuses)
    )


def _append(path: Path, data: bytes) -> None:
    with path.open("ab") as handle:
        handle.write(data)


def _write(path: Path, data: bytes) -> None:
    path.write_bytes(data)


def _size(path: Path) -> int:
    return path.stat().st_size


def _identity(path: Path) -> FileIdentity | None:
    return file_identity(path.stat())


def _rotate(path: Path, data: bytes) -> None:
    """Rename ``path`` away (its inode stays in use) and create a new file in its place."""
    path.rename(path.with_suffix(".1"))
    path.write_bytes(data)


def _make_directory(path: Path) -> None:
    """Replace the file at ``path`` with a directory, so opening it fails."""
    path.unlink()
    path.mkdir()


def _restore_file(path: Path, data: bytes) -> None:
    path.rmdir()
    path.write_bytes(data)


def _events(caplog: pytest.LogCaptureFixture, event: str) -> list[dict[str, object]]:
    return [
        dict(record.pulseops_fields)
        for record in caplog.records
        if getattr(record, "event", None) == event
    ]


async def _report_count(session_factory: SessionFactory) -> int:
    async with session_factory() as session:
        return await session.scalar(select(func.count()).select_from(AuditReport)) or 0


@pytest.fixture
def audits(
    session_factory: SessionFactory, frozen_clock: FrozenClock, settings: Settings
) -> AuditService:
    return AuditService(session_factory, frozen_clock, settings)


@pytest.fixture
def log_file(tmp_path: Path) -> Path:
    path = tmp_path / "app.jsonl"
    path.write_bytes(b"")
    return path


def _watcher(
    audits: AuditService,
    path: Path,
    fmt: LogFormat = LogFormat.JSONL,
    *,
    monitor_id: uuid.UUID | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> LogWatcher:
    return LogWatcher(audits, WatchTarget(path, fmt, monitor_id), max_bytes=MAX_BYTES, sleep=sleep)


# --- parse_watch_paths -----------------------------------------------------------------------


@pytest.mark.parametrize("raw", ["", "   ", ",", " , ,"])
def test_parse_watch_paths_blank_means_no_targets(raw: str):
    assert parse_watch_paths(raw) == ()


def test_parse_watch_paths_reads_path_format_and_optional_monitor():
    raw = "/var/log/nginx/access.log:nginx_combined, /srv/app.jsonl:jsonl:payments-api,"

    assert parse_watch_paths(raw) == (
        WatchSpec(Path("/var/log/nginx/access.log"), LogFormat.NGINX_COMBINED),
        WatchSpec(Path("/srv/app.jsonl"), LogFormat.JSONL, "payments-api"),
    )


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (r"C:\logs\app.jsonl:jsonl", WatchSpec(Path(r"C:\logs\app.jsonl"), LogFormat.JSONL)),
        (
            r"C:\logs\access.log:nginx_combined:edge",
            WatchSpec(Path(r"C:\logs\access.log"), LogFormat.NGINX_COMBINED, "edge"),
        ),
    ],
)
def test_parse_watch_paths_keeps_windows_drive_letters_in_the_path(raw: str, expected: WatchSpec):
    assert parse_watch_paths(raw) == (expected,)


def test_parse_watch_paths_allows_a_monitor_named_like_a_format():
    assert parse_watch_paths("/srv/a.log:jsonl:jsonl") == (
        WatchSpec(Path("/srv/a.log"), LogFormat.JSONL, "jsonl"),
    )


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        ("/srv/app.log", "has no valid format"),
        ("/srv/app.log:apache", "has no valid format"),
        ("/srv/app.log:jsonl:Bad Name", "has an invalid monitor name"),
        ("/srv/app.log:jsonl:", "has an invalid monitor name"),
        (":jsonl", "has an empty path"),
        ("/srv/a.log:jsonl,/srv/a.log:nginx_combined", "repeats a path"),
    ],
)
def test_parse_watch_paths_rejects_malformed_entries(raw: str, reason: str):
    with pytest.raises(ConfigurationError) as caught:
        parse_watch_paths(raw)

    assert caught.value.exit_code == 78
    assert "PULSEOPS_WATCH_PATHS entry" in caught.value.detail
    assert reason in caught.value.detail


def test_parse_watch_paths_names_the_position_of_the_bad_entry():
    with pytest.raises(ConfigurationError, match="entry 2 has no valid format"):
        parse_watch_paths("/srv/a.log:jsonl,/srv/b.log:csv")


async def test_resolve_watch_targets_maps_monitor_names_to_ids(
    session_factory: SessionFactory, frozen_clock: FrozenClock
):
    monitors = MonitorService(session_factory, frozen_clock)
    monitor = await monitors.create(
        MonitorCreate(name="edge", url="https://edge.example.test/health")
    )
    specs = parse_watch_paths("/a.log:jsonl,/b.log:nginx_combined:edge")

    targets = await resolve_watch_targets(specs, monitors)

    assert targets == [
        WatchTarget(Path("/a.log"), LogFormat.JSONL, None),
        WatchTarget(
            Path("/b.log"),
            LogFormat.NGINX_COMBINED,
            monitor.id,
            "edge",
            "https://edge.example.test/health",
        ),
    ]


async def test_resolve_watch_targets_raises_not_found_for_an_unknown_monitor(
    session_factory: SessionFactory, frozen_clock: FrozenClock
):
    monitors = MonitorService(session_factory, frozen_clock)

    with pytest.raises(NotFoundError) as caught:
        await resolve_watch_targets(parse_watch_paths("/a.log:jsonl:ghost"), monitors)

    assert caught.value.code == "monitor_not_found"
    assert caught.value.exit_code == 3


# --- LogTailer -------------------------------------------------------------------------------


def test_tailer_starts_at_the_end_of_the_file_by_default(log_file: Path):
    log_file.write_bytes(_jsonl(200, 200))
    tailer = LogTailer(log_file)

    tailer.start()

    assert tailer.offset == log_file.stat().st_size
    assert tailer.read(MAX_BYTES) == b""
    _append(log_file, b"new\n")
    assert tailer.read(MAX_BYTES) == b"new\n"


def test_tailer_starts_at_byte_zero_with_from_beginning(log_file: Path):
    existing = _jsonl(200, 404)
    log_file.write_bytes(existing)
    tailer = LogTailer(log_file)

    tailer.start(from_beginning=True)

    assert tailer.offset == 0
    assert tailer.read(MAX_BYTES) == existing


def test_tailer_buffers_a_partial_line_until_its_newline_arrives(log_file: Path):
    tailer = LogTailer(log_file)
    tailer.start()

    _append(log_file, b'{"ts": "2026-12-01T10:00:00Z", "sta')
    assert tailer.read(MAX_BYTES) == b""
    assert tailer.pending_bytes == len(b'{"ts": "2026-12-01T10:00:00Z", "sta')

    _append(log_file, b'tus": 200}\n{"ts": "2026-')
    assert tailer.read(MAX_BYTES) == b'{"ts": "2026-12-01T10:00:00Z", "status": 200}\n'
    assert tailer.pending_bytes == len(b'{"ts": "2026-')


def test_tailer_returns_only_whole_lines_from_a_multi_line_write(log_file: Path):
    tailer = LogTailer(log_file)
    tailer.start()

    _append(log_file, b"one\r\ntwo\nthr")

    assert tailer.read(MAX_BYTES) == b"one\r\ntwo\n"
    _append(log_file, b"ee\n")
    assert tailer.read(MAX_BYTES) == b"three\n"


def test_tailer_starting_mid_line_skips_the_rest_of_that_line(log_file: Path):
    log_file.write_bytes(b"complete\nhalf-writ")
    tailer = LogTailer(log_file)
    tailer.start()

    _append(log_file, b"ten line\nnext")
    assert tailer.read(MAX_BYTES) == b""
    _append(log_file, b" line\n")
    assert tailer.read(MAX_BYTES) == b"next line\n"


def test_tailer_waits_for_the_newline_that_ends_a_skipped_line(log_file: Path):
    log_file.write_bytes(b"half")
    tailer = LogTailer(log_file)
    tailer.start()

    _append(log_file, b"-still-half")
    assert tailer.read(MAX_BYTES) == b""
    _append(log_file, b"\nfresh\n")
    assert tailer.read(MAX_BYTES) == b"fresh\n"


def test_tailer_restarts_from_zero_when_the_file_is_rotated(
    log_file: Path, caplog: pytest.LogCaptureFixture
):
    tailer = LogTailer(log_file)
    tailer.start()
    _append(log_file, b"old line\nold partial")
    assert tailer.read(MAX_BYTES) == b"old line\n"

    log_file.rename(log_file.with_suffix(".1"))
    log_file.write_bytes(b"new line\n")
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert tailer.read(MAX_BYTES) == b"new line\n"

    assert tailer.offset == len(b"new line\n")
    assert tailer.pending_bytes == 0
    assert _events(caplog, "watch.rotated") == [
        {
            "path": str(log_file),
            "offset": len(b"old line\nold partial"),
            "dropped_partial_bytes": 11,
        }
    ]


def test_tailer_restarts_from_zero_when_the_file_is_truncated(
    log_file: Path, caplog: pytest.LogCaptureFixture
):
    tailer = LogTailer(log_file)
    tailer.start()
    _append(log_file, b"a long first line\n")
    assert tailer.read(MAX_BYTES) == b"a long first line\n"
    identity = tailer.identity

    with log_file.open("r+b") as handle:  # copytruncate keeps the same inode
        handle.truncate(0)
        handle.write(b"short\n")
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert tailer.read(MAX_BYTES) == b"short\n"

    assert tailer.identity == identity
    assert [event["offset"] for event in _events(caplog, "watch.truncated")] == [18]


def test_tailer_drops_a_skipped_partial_line_state_on_rotation(log_file: Path):
    log_file.write_bytes(b"half")
    tailer = LogTailer(log_file)
    tailer.start()

    log_file.rename(log_file.with_suffix(".1"))  # the old inode stays in use
    log_file.write_bytes(b"whole\n")

    assert tailer.read(MAX_BYTES) == b"whole\n"


def test_tailer_waits_for_a_missing_file_and_reads_it_from_the_start(tmp_path: Path):
    path = tmp_path / "later.log"
    tailer = LogTailer(path)
    tailer.start()

    assert (tailer.offset, tailer.identity) == (0, None)
    assert tailer.read(MAX_BYTES) == b""

    path.write_bytes(b"first\n")
    assert tailer.read(MAX_BYTES) == b"first\n"


def test_tailer_keeps_its_place_while_the_file_is_briefly_missing(log_file: Path):
    tailer = LogTailer(log_file)
    tailer.start()
    _append(log_file, b"before\n")
    assert tailer.read(MAX_BYTES) == b"before\n"

    log_file.rename(log_file.with_suffix(".1"))
    assert tailer.read(MAX_BYTES) == b""
    assert tailer.offset == len(b"before\n")

    log_file.write_bytes(b"after\n")
    assert tailer.read(MAX_BYTES) == b"after\n"


def test_tailer_bounds_an_over_long_line_and_hands_on_one_oversized_line(log_file: Path):
    tailer = LogTailer(log_file)
    tailer.start()

    _append(log_file, b"x" * (MAX_LINE_BYTES * 3))
    assert tailer.read(MAX_BYTES) == b""
    assert tailer.pending_bytes == MAX_PENDING_BYTES
    _append(log_file, b"y" * MAX_LINE_BYTES)
    assert tailer.read(MAX_BYTES) == b""
    assert tailer.pending_bytes == MAX_PENDING_BYTES

    _append(log_file, b"zzz\nnext\n")
    batch = tailer.read(MAX_BYTES)

    assert batch == b"x" * MAX_PENDING_BYTES + b"\nnext\n"
    assert tailer.pending_bytes == 0


def test_tailer_keeps_a_line_exactly_at_the_limit(log_file: Path):
    tailer = LogTailer(log_file)
    tailer.start()
    line = b"a" * MAX_LINE_BYTES + b"\r"

    _append(log_file, line)
    assert tailer.read(MAX_BYTES) == b""
    _append(log_file, b"\n")

    assert tailer.read(MAX_BYTES) == line + b"\n"


def test_tailer_reads_a_burst_over_several_polls_within_max_bytes(log_file: Path):
    tailer = LogTailer(log_file)
    tailer.start()
    line = b"z" * 99 + b"\n"
    _append(log_file, line * (3 * MIN_READ_BYTES // 100))
    max_bytes = 2 * MIN_READ_BYTES

    batches = []
    while batch := tailer.read(max_bytes):
        batches.append(batch)

    assert all(len(batch) <= max_bytes for batch in batches)
    assert len(batches) == 2
    assert b"".join(batches) == line * (3 * MIN_READ_BYTES // 100)


def test_tailer_read_error_propagates_and_keeps_the_offset(log_file: Path):
    tailer = LogTailer(log_file)
    tailer.start()
    log_file.unlink()
    log_file.mkdir()

    with pytest.raises(OSError):  # noqa: PT011 - the platform picks the subclass
        tailer.read(MAX_BYTES)

    assert tailer.offset == 0


def test_file_identity_is_unknown_when_the_filesystem_reports_no_inode(log_file: Path):
    stat = log_file.stat()
    fields = list(stat)
    fields[1] = 0  # st_ino
    without_inode = os.stat_result(fields)

    assert file_identity(stat) == FileIdentity(stat.st_dev, stat.st_ino)
    assert file_identity(without_inode) is None


# --- LogWatcher.poll_once --------------------------------------------------------------------


async def test_poll_audits_new_jsonl_lines_into_a_completed_report(
    audits: AuditService, log_file: Path, session_factory: SessionFactory
):
    _write(log_file, _jsonl(200, 200))  # existing lines are not audited
    watcher = _watcher(audits, log_file)
    await watcher.start()
    _append(log_file, _jsonl(200, 500, 404, minute=5))

    report = await watcher.poll_once()

    assert report is not None
    assert report.status is AuditStatus.COMPLETED
    assert report.source_name == "app.jsonl"
    assert report.log_format is LogFormat.JSONL
    assert (report.lines_total, report.lines_parsed, report.lines_rejected) == (3, 3, 0)
    assert report.summary["status_codes"] == {"200": 1, "404": 1, "500": 1}
    assert report.monitor_id is None
    assert await _report_count(session_factory) == 1


async def test_poll_audits_nginx_combined_lines_for_a_monitor(
    audits: AuditService,
    tmp_path: Path,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
):
    monitor = await MonitorService(session_factory, frozen_clock).create(
        MonitorCreate(name="edge", url="https://edge.example.test/health")
    )
    path = tmp_path / "access.log"
    _write(path, b"")
    watcher = _watcher(audits, path, LogFormat.NGINX_COMBINED, monitor_id=monitor.id)
    await watcher.start()
    _append(path, NGINX_LINE * 4)

    report = await watcher.poll_once()

    assert report is not None
    assert report.log_format is LogFormat.NGINX_COMBINED
    assert report.monitor_id == monitor.id
    assert (report.lines_total, report.lines_rejected) == (4, 0)


async def test_poll_without_new_complete_lines_writes_no_report(
    audits: AuditService, log_file: Path, session_factory: SessionFactory
):
    watcher = _watcher(audits, log_file)
    await watcher.start()

    assert await watcher.poll_once() is None
    _append(log_file, b'{"ts": "2026-12-01T10:00:00Z"')
    assert await watcher.poll_once() is None

    assert await _report_count(session_factory) == 0


async def test_split_write_is_audited_as_one_valid_line(audits: AuditService, log_file: Path):
    watcher = _watcher(audits, log_file)
    await watcher.start()
    line = _jsonl(503)

    _append(log_file, line[:17])
    assert await watcher.poll_once() is None
    _append(log_file, line[17:])
    report = await watcher.poll_once()

    assert report is not None
    assert (report.lines_total, report.lines_parsed, report.lines_rejected) == (1, 1, 0)


async def test_over_long_line_counts_as_one_rejected_line(audits: AuditService, log_file: Path):
    watcher = _watcher(audits, log_file)
    await watcher.start()
    _append(log_file, b"{" + b"x" * (MAX_LINE_BYTES * 2))
    assert await watcher.poll_once() is None

    _append(log_file, b"}\n" + _jsonl(*[200] * 9))
    report = await watcher.poll_once()

    assert report is not None
    assert (report.lines_total, report.lines_parsed, report.lines_rejected) == (10, 9, 1)


async def test_rejected_batch_logs_a_warning_and_the_next_batch_still_audits(
    audits: AuditService,
    log_file: Path,
    session_factory: SessionFactory,
    caplog: pytest.LogCaptureFixture,
):
    watcher = _watcher(audits, log_file)
    await watcher.start()
    _append(log_file, b"garbage\n" * 5)

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert await watcher.poll_once() is None

    [rejected] = _events(caplog, "watch.rejected")
    assert rejected["batch_bytes"] == len(b"garbage\n" * 5)
    async with session_factory() as session:
        failed = await session.get(AuditReport, uuid.UUID(str(rejected["report_id"])))
        assert failed is not None
        assert failed.status is AuditStatus.FAILED

    _append(log_file, _jsonl(200, 201))
    report = await watcher.poll_once()

    assert report is not None
    assert report.status is AuditStatus.COMPLETED
    assert report.lines_total == 2


async def test_failed_audit_is_logged_and_the_watcher_keeps_going(
    audits: AuditService,
    log_file: Path,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
    caplog: pytest.LogCaptureFixture,
):
    monitors = MonitorService(session_factory, frozen_clock)
    monitor = await monitors.create(
        MonitorCreate(name="gone", url="https://gone.example.test/health")
    )
    watcher = _watcher(audits, log_file, monitor_id=monitor.id)
    await watcher.start()
    await monitors.delete(monitor.id)
    _append(log_file, _jsonl(200))

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert await watcher.poll_once() is None

    assert [event["code"] for event in _events(caplog, "watch.failed")] == ["monitor_not_found"]
    assert watcher.tailer.offset == _size(log_file)


async def test_read_error_is_logged_and_does_not_stop_the_watcher(
    audits: AuditService, log_file: Path, caplog: pytest.LogCaptureFixture
):
    watcher = _watcher(audits, log_file)
    await watcher.start()
    _make_directory(log_file)

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert await watcher.poll_once() is None

    [error] = _events(caplog, "watch.read_error")
    assert error["path"] == str(log_file)
    assert isinstance(error["error_class"], str)

    _restore_file(log_file, _jsonl(200))
    report = await watcher.poll_once()
    assert report is not None
    assert report.lines_total == 1


async def test_start_on_an_unreadable_path_raises_configuration_error(
    audits: AuditService, tmp_path: Path
):
    directory = tmp_path / "not-a-file"
    directory.mkdir()
    watcher = _watcher(audits, directory)

    with pytest.raises(ConfigurationError) as caught:
        await watcher.start()

    assert caught.value.exit_code == 78
    assert "not-a-file" in caught.value.detail


async def test_start_logs_watch_started_with_the_offset(
    audits: AuditService, log_file: Path, caplog: pytest.LogCaptureFixture
):
    _write(log_file, _jsonl(200))
    watcher = _watcher(audits, log_file)

    with caplog.at_level(logging.INFO, logger=LOGGER):
        await watcher.start()

    assert _events(caplog, "watch.started") == [
        {
            "path": str(log_file),
            "log_format": "jsonl",
            "monitor_id": None,
            "offset": _size(log_file),
            "start": "end",
        }
    ]


# --- LogWatcher.run --------------------------------------------------------------------------


async def test_run_polls_on_each_interval_and_stops_when_asked(
    audits: AuditService, log_file: Path, caplog: pytest.LogCaptureFixture
):
    stop = asyncio.Event()
    slept: list[float] = []
    reports: list[AuditReportRead] = []
    batches = [_jsonl(200), b"", _jsonl(500, 500, minute=1)]

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)
        if batches:
            _append(log_file, batches.pop(0))
        else:
            stop.set()

    watcher = _watcher(audits, log_file, sleep=fake_sleep)
    await watcher.start()

    with caplog.at_level(logging.INFO, logger=LOGGER):
        await watcher.run(stop, interval=7, on_report=reports.append)

    assert slept == [7, 7, 7, 7]
    assert [report.lines_total for report in reports] == [1, 2]
    assert [event["offset"] for event in _events(caplog, "watch.stopped")] == [_size(log_file)]


async def test_run_audits_the_last_complete_lines_on_stop(audits: AuditService, log_file: Path):
    stop = asyncio.Event()
    reports: list[AuditReportRead] = []

    async def fake_sleep(seconds: float) -> None:
        _append(log_file, _jsonl(200, 200, 200) + b'{"ts": "unfinished')
        stop.set()

    watcher = _watcher(audits, log_file, sleep=fake_sleep)
    await watcher.start()

    await watcher.run(stop, interval=5, on_report=reports.append)

    assert [report.lines_total for report in reports] == [3]
    assert watcher.tailer.pending_bytes == len(b'{"ts": "unfinished')


async def test_run_wakes_from_its_sleep_as_soon_as_stop_is_set(
    audits: AuditService, log_file: Path
):
    stop = asyncio.Event()
    sleeping = asyncio.Event()

    async def endless_sleep(seconds: float) -> None:
        sleeping.set()
        await asyncio.Event().wait()  # never returns on its own

    watcher = _watcher(audits, log_file, sleep=endless_sleep)
    await watcher.start()
    task = asyncio.create_task(watcher.run(stop, interval=3600))

    await sleeping.wait()
    stop.set()
    await asyncio.wait_for(task, timeout=5)

    assert task.done()
    assert task.exception() is None


async def test_run_propagates_cancellation(audits: AuditService, log_file: Path):
    sleeping = asyncio.Event()

    async def endless_sleep(seconds: float) -> None:
        sleeping.set()
        await asyncio.Event().wait()

    watcher = _watcher(audits, log_file, sleep=endless_sleep)
    await watcher.start()
    task = asyncio.create_task(watcher.run(asyncio.Event(), interval=3600))
    await sleeping.wait()

    task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await task


async def test_run_without_a_callback_still_audits(
    audits: AuditService, log_file: Path, session_factory: SessionFactory
):
    stop = asyncio.Event()

    async def fake_sleep(seconds: float) -> None:
        _append(log_file, _jsonl(200))
        stop.set()

    watcher = _watcher(audits, log_file, sleep=fake_sleep)
    await watcher.start()

    await watcher.run(stop)

    assert await _report_count(session_factory) == 1


# --- alerts (§8.6) ---------------------------------------------------------------------------


class RecordingQueue:
    """An ``AlertQueue`` that keeps every alert it is handed, or fails with ``error``."""

    def __init__(self, error: Exception | None = None) -> None:
        self.alerts: list[Alert] = []
        self._error = error

    async def enqueue(self, session: AsyncSession, alert: Alert) -> None:
        if self._error is not None:
            raise self._error
        self.alerts.append(alert)


def _alerting_watcher(
    audits: AuditService, target: WatchTarget, queue: RecordingQueue
) -> LogWatcher:
    return LogWatcher(audits, target, max_bytes=MAX_BYTES, alerts=queue)


def _sensitive_paths(count: int) -> bytes:
    """``count`` JSONL requests for ``/.env``: AUD004 fires (warning)."""
    return b"".join(
        json.dumps({"ts": f"2026-12-01T10:00:{i:02d}Z", "status": 404, "path": "/.env"}).encode()
        + b"\n"
        for i in range(count)
    )


async def test_warning_batch_alerts_with_the_report(audits: AuditService, log_file: Path):
    queue = RecordingQueue()
    watcher = _alerting_watcher(audits, WatchTarget(log_file, LogFormat.JSONL), queue)
    await watcher.start()
    _append(log_file, _sensitive_paths(3))

    report = await watcher.poll_once()

    assert report is not None
    assert report.max_severity is Severity.WARNING
    [alert] = queue.alerts
    assert alert.event is AlertEvent.AUDIT_FINDINGS
    assert alert.severity is Severity.WARNING
    assert alert.audit_report == report
    assert alert.monitor is None
    assert "AUD004" in alert.summary


async def test_critical_batch_alerts_with_the_watched_monitor(
    audits: AuditService, log_file: Path, session_factory: SessionFactory, frozen_clock: FrozenClock
):
    monitor = await MonitorService(session_factory, frozen_clock).create(
        MonitorCreate(name="edge", url="https://edge.example.test/health")
    )
    queue = RecordingQueue()
    target = WatchTarget(log_file, LogFormat.JSONL, monitor.id, monitor.name, monitor.url)
    watcher = _alerting_watcher(audits, target, queue)
    await watcher.start()
    _append(log_file, _jsonl(*[500] * 20))  # AUD002 error burst: critical

    report = await watcher.poll_once()

    assert report is not None
    assert report.max_severity is Severity.CRITICAL
    [alert] = queue.alerts
    assert alert.severity is Severity.CRITICAL
    assert alert.monitor == AlertMonitor(monitor.id, "edge", "https://edge.example.test/health")


@pytest.mark.parametrize(
    ("lines", "severity"),
    [
        (_jsonl(200, 201, 204), Severity.NONE),
        # 1 rejected line in 100: AUD007 parse quality (info).
        (_jsonl(*[200] * 50) + _jsonl(*[200] * 49, minute=1) + b"garbage\n", Severity.INFO),
    ],
)
async def test_clean_and_info_batches_do_not_alert(
    audits: AuditService, log_file: Path, lines: bytes, severity: Severity
):
    queue = RecordingQueue()
    watcher = _alerting_watcher(audits, WatchTarget(log_file, LogFormat.JSONL), queue)
    await watcher.start()
    _append(log_file, lines)

    report = await watcher.poll_once()

    assert report is not None
    assert report.max_severity is severity
    assert queue.alerts == []


async def test_rejected_and_empty_batches_do_not_alert(audits: AuditService, log_file: Path):
    queue = RecordingQueue()
    watcher = _alerting_watcher(audits, WatchTarget(log_file, LogFormat.JSONL), queue)
    await watcher.start()

    assert await watcher.poll_once() is None
    _append(log_file, b"garbage\n" * 5)
    assert await watcher.poll_once() is None

    assert queue.alerts == []


async def test_a_report_that_cannot_queue_its_alert_is_not_completed(
    audits: AuditService, log_file: Path, session_factory: SessionFactory
):
    queue = RecordingQueue(DatabaseUnavailableError("Database unavailable: locked"))
    watcher = _alerting_watcher(audits, WatchTarget(log_file, LogFormat.JSONL), queue)
    await watcher.start()
    _append(log_file, _sensitive_paths(3))

    assert await watcher.poll_once() is None

    # No completed report without its alert: the recovery job ends this one as failed (§12.1).
    async with session_factory() as session:
        [report] = (await session.execute(select(AuditReport))).scalars()
    assert report.status is AuditStatus.RUNNING


def test_alert_monitor_needs_the_resolved_name_and_url(tmp_path: Path):
    monitor_id = uuid.uuid4()

    assert WatchTarget(tmp_path, LogFormat.JSONL).alert_monitor is None
    assert WatchTarget(tmp_path, LogFormat.JSONL, monitor_id).alert_monitor is None
    assert WatchTarget(
        tmp_path, LogFormat.JSONL, monitor_id, "edge", "https://e.test/"
    ).alert_monitor == AlertMonitor(monitor_id, "edge", "https://e.test/")


# --- #54: persisted offsets (§12.5, ADR-15) ---------------------------------------------------


def test_tailer_start_reports_where_it_starts(tmp_path: Path, log_file: Path):
    _write(log_file, b"old\n")

    assert LogTailer(log_file).start() is WatchStartMode.END
    assert LogTailer(log_file).start(from_beginning=True) is WatchStartMode.BEGINNING
    assert LogTailer(tmp_path / "later.log").start() is WatchStartMode.MISSING


def test_tailer_committed_offset_stops_before_an_unfinished_line(log_file: Path):
    tailer = LogTailer(log_file)
    tailer.start()
    _append(log_file, b"one\ntw")

    assert tailer.read(MAX_BYTES) == b"one\n"
    assert (tailer.offset, tailer.committed_offset) == (6, 4)
    assert tailer.position == SavedOffset(tailer.identity, 4)

    _append(log_file, b"o\n")
    assert tailer.read(MAX_BYTES) == b"two\n"
    assert tailer.committed_offset == tailer.offset == 8


def test_tailer_committed_offset_of_an_over_long_line_stays_at_its_start(log_file: Path):
    tailer = LogTailer(log_file)
    tailer.start()
    _append(log_file, b"ok\n" + b"x" * (MAX_PENDING_BYTES + 10))

    assert tailer.read(MAX_BYTES) == b"ok\n"
    assert tailer.committed_offset == 3
    _append(log_file, b"y" * 10)
    assert tailer.read(MAX_BYTES) == b""
    assert tailer.committed_offset == 3

    _append(log_file, b"\nnext\n")
    assert tailer.read(MAX_BYTES) == b"x" * MAX_PENDING_BYTES + b"\nnext\n"
    assert tailer.committed_offset == _size(log_file)


def test_tailer_committed_offset_follows_a_skipped_partial_first_line(log_file: Path):
    _write(log_file, b"half")
    tailer = LogTailer(log_file)
    tailer.start()

    # Mid-line, but only a fragment of a line from before the watch: safe to persist.
    assert tailer.committed_offset == 4
    _append(log_file, b"-rest\nwhole\n")
    assert tailer.read(MAX_BYTES) == b"whole\n"
    assert tailer.committed_offset == _size(log_file)


def test_tailer_committed_offset_resets_on_rotation(log_file: Path):
    tailer = LogTailer(log_file)
    tailer.start()
    _append(log_file, b"old\n")
    tailer.read(MAX_BYTES)

    log_file.rename(log_file.with_suffix(".1"))
    log_file.write_bytes(b"new\npart")

    assert tailer.read(MAX_BYTES) == b"new\n"
    assert tailer.committed_offset == 4


def test_tailer_resume_without_a_saved_offset_starts_at_the_end(log_file: Path):
    _write(log_file, b"huge pre-existing log\n")
    tailer = LogTailer(log_file)

    assert tailer.resume(None) is WatchStartMode.END
    assert tailer.offset == tailer.committed_offset == _size(log_file)
    assert tailer.read(MAX_BYTES) == b""


def test_tailer_resume_reads_lines_written_since_the_saved_offset(log_file: Path):
    _write(log_file, b"audited\n")
    first = LogTailer(log_file)
    first.start(from_beginning=True)
    assert first.read(MAX_BYTES) == b"audited\n"
    saved = first.position
    _append(log_file, b"written while down\n")

    tailer = LogTailer(log_file)

    assert tailer.resume(saved) is WatchStartMode.SAVED
    assert tailer.offset == tailer.committed_offset == len(b"audited\n")
    assert tailer.read(MAX_BYTES) == b"written while down\n"


def test_tailer_resume_at_exactly_the_file_size_reads_nothing_old(log_file: Path):
    _write(log_file, b"line\n")
    tailer = LogTailer(log_file)

    assert tailer.resume(SavedOffset(_identity(log_file), 5)) is WatchStartMode.SAVED
    assert tailer.read(MAX_BYTES) == b""


def test_tailer_resume_restarts_at_zero_after_a_rotation(
    log_file: Path, caplog: pytest.LogCaptureFixture
):
    _write(log_file, b"old line\n")
    saved = SavedOffset(_identity(log_file), 9)
    log_file.rename(log_file.with_suffix(".1"))  # the old inode stays in use
    log_file.write_bytes(b"new line one\nnew line two\n")
    tailer = LogTailer(log_file)

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert tailer.resume(saved) is WatchStartMode.ROTATED

    assert tailer.offset == tailer.committed_offset == 0
    assert tailer.identity == _identity(log_file)
    assert tailer.read(MAX_BYTES) == b"new line one\nnew line two\n"
    assert _events(caplog, "watch.rotated") == [
        {"path": str(log_file), "offset": 9, "dropped_partial_bytes": 0}
    ]


def test_tailer_resume_restarts_at_zero_after_a_truncation(
    log_file: Path, caplog: pytest.LogCaptureFixture
):
    _write(log_file, b"a long first line\n")
    saved = SavedOffset(_identity(log_file), 18)
    with log_file.open("r+b") as handle:  # copytruncate keeps the same inode
        handle.truncate(0)
        handle.write(b"short\n")
    tailer = LogTailer(log_file)

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert tailer.resume(saved) is WatchStartMode.TRUNCATED

    assert tailer.read(MAX_BYTES) == b"short\n"
    assert [event["offset"] for event in _events(caplog, "watch.truncated")] == [18]


@pytest.mark.parametrize("which", ["saved", "current"])
def test_tailer_resume_with_an_unknown_identity_compares_sizes_only(
    log_file: Path, monkeypatch: pytest.MonkeyPatch, which: str
):
    _write(log_file, b"one\ntwo\n")
    known = _identity(log_file)
    saved = SavedOffset(None if which == "saved" else FileIdentity(1, 1), 4)
    if which == "current":  # e.g. an SMB share that reports inode 0
        monkeypatch.setattr("pulseops.services.log_watch.file_identity", lambda stat: None)
    tailer = LogTailer(log_file)

    assert tailer.resume(saved) is WatchStartMode.SAVED
    assert tailer.read(MAX_BYTES) == b"two\n"
    assert tailer.identity == (known if which == "saved" else None)


def test_tailer_resume_inside_a_line_skips_the_rest_of_it(log_file: Path):
    # Saved while skipping the tail of a pre-existing line: resume skips it again.
    _write(log_file, b"half")
    first = LogTailer(log_file)
    first.start()
    saved = first.position
    _append(log_file, b"-rest\nwhole\n")
    tailer = LogTailer(log_file)

    assert tailer.resume(saved) is WatchStartMode.SAVED
    assert tailer.read(MAX_BYTES) == b"whole\n"


def test_tailer_resume_keeps_the_saved_position_while_the_file_is_missing(log_file: Path):
    _write(log_file, b"seen\n")
    saved = SavedOffset(_identity(log_file), 5)
    moved = log_file.rename(log_file.with_suffix(".tmp"))
    tailer = LogTailer(log_file)

    assert tailer.resume(saved) is WatchStartMode.MISSING
    assert tailer.position == saved
    assert tailer.read(MAX_BYTES) == b""

    moved.rename(log_file)  # the same file is back (a late mount), with a new line
    _append(log_file, b"new\n")
    assert tailer.read(MAX_BYTES) == b"new\n"


def test_tailer_resume_detects_a_rotation_once_a_missing_file_returns(log_file: Path):
    _write(log_file, b"seen\n")
    saved = SavedOffset(_identity(log_file), 5)
    log_file.rename(log_file.with_suffix(".1"))
    tailer = LogTailer(log_file)
    assert tailer.resume(saved) is WatchStartMode.MISSING

    log_file.write_bytes(b"fresh file\n")

    assert tailer.read(MAX_BYTES) == b"fresh file\n"


def test_watch_path_key_is_absolute_and_case_normalised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    monkeypatch.chdir(tmp_path)

    assert watch_path_key(Path("logs/../app.log")) == os.path.normcase(str(tmp_path / "app.log"))
    assert watch_path_key(tmp_path / "app.log") == watch_path_key(Path("app.log"))


def test_watch_path_key_refuses_a_path_too_long_to_store():
    long_path = Path("/" + "d" * MAX_PATH_KEY_LENGTH) / "app.log"

    with pytest.raises(ConfigurationError, match="longer than 1024 characters"):
        watch_path_key(long_path)


class RecordingOffsets:
    """An in-memory ``OffsetStore`` that records each save and can fail on demand."""

    def __init__(self, saved: dict[str, SavedOffset] | None = None) -> None:
        self.rows: dict[str, SavedOffset] = dict(saved or {})
        self.saves: list[tuple[str, SavedOffset, uuid.UUID | None]] = []
        self.failures = 0
        self.before_save: Callable[[], Awaitable[None]] | None = None

    async def load(self, path_key: str) -> SavedOffset | None:
        return self.rows.get(path_key)

    async def save(self, path_key: str, saved: SavedOffset, monitor_id: uuid.UUID | None) -> None:
        if self.before_save is not None:
            await self.before_save()
        if self.failures:
            self.failures -= 1
            raise DatabaseUnavailableError("Database unavailable: disk I/O error")
        self.rows[path_key] = saved
        self.saves.append((path_key, saved, monitor_id))


def _stored(
    audits: AuditService, path: Path, offsets: object, *, monitor_id: uuid.UUID | None = None
) -> LogWatcher:
    return LogWatcher(
        audits,
        WatchTarget(path, LogFormat.JSONL, monitor_id),
        max_bytes=MAX_BYTES,
        offsets=offsets,  # type: ignore[arg-type]  # a structural OffsetStore
    )


class CrashingAudits(AuditService):
    """An ``AuditService`` whose next audit dies mid-batch, as a crashing process would."""

    def __init__(self, inner: AuditService, error: BaseException) -> None:
        self._inner = inner
        self._error: BaseException | None = error

    async def run_audit(self, *args: object, **kwargs: object) -> AuditReportRead:
        if self._error is not None:
            error, self._error = self._error, None
            raise error
        return await self._inner.run_audit(*args, **kwargs)  # type: ignore[arg-type]  # pass-through


async def test_a_first_watch_saves_its_start_at_the_end_of_the_file(
    audits: AuditService, log_file: Path, caplog: pytest.LogCaptureFixture
):
    _write(log_file, _jsonl(200, 200))
    offsets = RecordingOffsets()
    watcher = _stored(audits, log_file, offsets)

    with caplog.at_level(logging.INFO, logger=LOGGER):
        assert await watcher.start() is WatchStartMode.END

    key = watch_path_key(log_file)
    assert offsets.saves == [(key, SavedOffset(_identity(log_file), _size(log_file)), None)]
    assert [event["start"] for event in _events(caplog, "watch.started")] == ["end"]
    assert await watcher.poll_once() is None  # pre-existing lines are not re-ingested


async def test_a_restarted_watcher_audits_lines_written_while_it_was_down(
    audits: AuditService,
    log_file: Path,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
):
    offsets = LogWatchOffsetService(session_factory, frozen_clock)
    _write(log_file, _jsonl(200))
    first = _stored(audits, log_file, offsets)
    await first.start()
    _append(log_file, _jsonl(200, 200))
    assert (await first.poll_once()).lines_total == 2  # type: ignore[union-attr]

    _append(log_file, _jsonl(500, 500, 500, minute=1))  # written while the worker is down
    restarted = _stored(audits, log_file, offsets)

    assert await restarted.start() is WatchStartMode.SAVED
    report = await restarted.poll_once()
    assert report is not None
    assert (report.lines_total, report.lines_parsed) == (3, 3)
    assert await offsets.load(watch_path_key(log_file)) == SavedOffset(
        _identity(log_file), _size(log_file)
    )


async def test_the_offset_is_saved_only_after_the_batch_is_audited(
    audits: AuditService, log_file: Path, session_factory: SessionFactory
):
    offsets = RecordingOffsets()
    watcher = _stored(audits, log_file, offsets)
    await watcher.start()
    reports_at_save: list[int] = []

    async def count_reports() -> None:
        reports_at_save.append(await _report_count(session_factory))

    offsets.before_save = count_reports
    _append(log_file, _jsonl(200))

    await watcher.poll_once()

    assert reports_at_save == [1]
    assert offsets.saves[-1][1].offset == _size(log_file)


async def test_the_saved_offset_never_passes_an_unfinished_trailing_line(
    audits: AuditService, log_file: Path
):
    offsets = RecordingOffsets()
    watcher = _stored(audits, log_file, offsets)
    await watcher.start()
    whole = _jsonl(200)
    _append(log_file, whole + b'{"ts": "2026-12-01T10:')

    await watcher.poll_once()

    assert offsets.saves[-1][1].offset == len(whole)
    # A restart re-reads the unfinished line once it is complete: nothing is lost or split.
    _append(log_file, b'05:00Z", "status": 503}\n')
    restarted = _stored(audits, log_file, offsets)
    assert await restarted.start() is WatchStartMode.SAVED
    report = await restarted.poll_once()
    assert report is not None
    assert (report.lines_total, report.lines_rejected) == (1, 0)


async def test_rejected_and_failed_batches_are_handled_and_move_the_offset(
    audits: AuditService,
    log_file: Path,
    session_factory: SessionFactory,
    frozen_clock: FrozenClock,
):
    offsets = RecordingOffsets()
    monitors = MonitorService(session_factory, frozen_clock)
    monitor = await monitors.create(
        MonitorCreate(name="gone", url="https://gone.example.test/health")
    )
    watcher = _stored(audits, log_file, offsets, monitor_id=monitor.id)
    await watcher.start()

    _append(log_file, b"not json\n" * 3)
    assert await watcher.poll_once() is None  # rejected: dropped by policy, not retried
    assert offsets.saves[-1][1].offset == _size(log_file)
    assert offsets.saves[-1][2] == monitor.id

    await monitors.delete(monitor.id)
    _append(log_file, _jsonl(200))
    assert await watcher.poll_once() is None  # failed (monitor_not_found): dropped by policy
    assert offsets.saves[-1][1].offset == _size(log_file)


@pytest.mark.parametrize(
    "crash", [RuntimeError("worker crashed"), asyncio.CancelledError()], ids=["error", "cancel"]
)
async def test_a_crash_mid_batch_keeps_the_offset_and_a_restart_re_audits_the_batch(
    audits: AuditService,
    log_file: Path,
    session_factory: SessionFactory,
    crash: BaseException,
):
    offsets = RecordingOffsets()
    watcher = _stored(CrashingAudits(audits, crash), log_file, offsets)
    await watcher.start()
    start = offsets.rows[watch_path_key(log_file)]
    _append(log_file, _jsonl(200, 200))

    with pytest.raises(type(crash)):
        await watcher.poll_once()

    assert offsets.rows[watch_path_key(log_file)] == start
    restarted = _stored(audits, log_file, offsets)
    await restarted.start()
    report = await restarted.poll_once()
    assert report is not None
    assert report.lines_total == 2
    assert await _report_count(session_factory) == 1


async def test_a_failed_offset_save_is_logged_and_retried_after_the_next_poll(
    audits: AuditService, log_file: Path, caplog: pytest.LogCaptureFixture
):
    offsets = RecordingOffsets()
    watcher = _stored(audits, log_file, offsets)
    await watcher.start()
    offsets.failures = 1
    _append(log_file, _jsonl(200))

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        report = await watcher.poll_once()

    assert report is not None  # the audit itself stands
    assert _events(caplog, "watch.offset_save_failed") == [
        {"path": str(log_file), "code": "database_unavailable", "offset": _size(log_file)}
    ]
    assert len(offsets.saves) == 1  # only the start position so far

    assert await watcher.poll_once() is None  # nothing new, but the pending save goes through
    assert offsets.saves[-1][1].offset == _size(log_file)


async def test_an_unchanged_position_is_not_saved_again(audits: AuditService, log_file: Path):
    offsets = RecordingOffsets()
    watcher = _stored(audits, log_file, offsets)
    await watcher.start()

    await watcher.poll_once()
    _append(log_file, b'{"ts": "2026-12-01T10:')  # only an unfinished line
    await watcher.poll_once()

    assert len(offsets.saves) == 1


async def test_a_read_error_saves_nothing(
    audits: AuditService, log_file: Path, caplog: pytest.LogCaptureFixture
):
    offsets = RecordingOffsets()
    watcher = _stored(audits, log_file, offsets)
    await watcher.start()
    _make_directory(log_file)

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        assert await watcher.poll_once() is None

    assert len(offsets.saves) == 1
    assert len(_events(caplog, "watch.read_error")) == 1


async def test_a_rotation_found_by_an_empty_poll_saves_the_reset_position(
    audits: AuditService, log_file: Path
):
    offsets = RecordingOffsets()
    _write(log_file, _jsonl(200))
    watcher = _stored(audits, log_file, offsets)
    await watcher.start()

    _rotate(log_file, b"")
    assert await watcher.poll_once() is None

    assert offsets.saves[-1][1] == SavedOffset(_identity(log_file), 0)


async def test_a_watcher_without_a_store_never_persists(audits: AuditService, log_file: Path):
    # `pulseops audit watch`: the v0.2 behaviour, no offset store at all.
    watcher = _watcher(audits, log_file)

    assert await watcher.start(from_beginning=True) is WatchStartMode.BEGINNING
    _append(log_file, _jsonl(200))
    assert (await watcher.poll_once()) is not None
