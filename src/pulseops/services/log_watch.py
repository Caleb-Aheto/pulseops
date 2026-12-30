"""Live log watching: tail a file and audit each batch of new complete lines (ARCHITECTURE §12.5).

The tailer polls with the standard library only (``os.fstat`` file identity plus a byte
offset), so it behaves the same on Linux, Windows and container bind mounts, where change
notifications are unreliable. It reopens the file on every poll and never holds it open
between polls, so log rotation on Windows is not blocked by an open handle.

Each poll that finds new complete lines hands exactly those bytes to
:meth:`AuditService.run_audit`, which persists an ordinary ``AuditReport``. A failed batch is
logged and dropped, never retried, and the watcher keeps going. A completed report whose
``max_severity`` is ``warning`` or ``critical`` is saved together with its alert (§8.6), which is
sent later, so a slow webhook never blocks the watcher.

Given an :class:`OffsetStore` (the worker's watches, ADR-15), a watcher resumes from the
position saved by the previous run when the file is still the same file and not shorter, and
saves its position after each handled batch, never past an unfinished trailing line. Without
one (``pulseops audit watch``) nothing is persisted.
"""

import asyncio
import enum
import io
import logging
import os
import re
import uuid
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Protocol

from sqlalchemy.ext.asyncio import AsyncSession

from pulseops.audit.engine import MAX_LINE_BYTES
from pulseops.core.errors import AuditRejectedError, ConfigurationError, PulseOpsError
from pulseops.core.logging import log_event
from pulseops.domain.enums import LogFormat, WatchStartMode
from pulseops.schemas.audits import AuditReportRead
from pulseops.services.alerts import AlertMonitor, AlertQueue, audit_alert
from pulseops.services.audits import CHUNK_BYTES, AuditService
from pulseops.services.monitors import MonitorService

logger = logging.getLogger(__name__)

type Sleep = Callable[[float], Awaitable[None]]
type ReportCallback = Callable[[AuditReportRead], None]

DEFAULT_INTERVAL_SECONDS: Final = 5
# The longest unfinished trailing line kept in memory. One byte over the engine's limit plus
# room for a `\r`: when its newline arrives the engine still counts it as one rejected line.
MAX_PENDING_BYTES: Final = MAX_LINE_BYTES + 2
# A poll reads at least this much, so a tiny `max_bytes` can never stall the tailer.
MIN_READ_BYTES: Final = CHUNK_BYTES
_FORMATS: Final = frozenset(fmt.value for fmt in LogFormat)
_SETTING: Final = "PULSEOPS_WATCH_PATHS"
_MONITOR_NAME: Final = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
# The longest path key ``log_watch_offsets.path_key`` stores (§12.5).
MAX_PATH_KEY_LENGTH: Final = 1024


@dataclass(frozen=True, slots=True)
class WatchSpec:
    """One ``PULSEOPS_WATCH_PATHS`` entry: a file, its format and an optional monitor name."""

    path: Path
    fmt: LogFormat
    monitor: str | None = None


@dataclass(frozen=True, slots=True)
class WatchTarget:
    """A file to watch, with its monitor resolved to an id (plus its name and URL for alerts)."""

    path: Path
    fmt: LogFormat
    monitor_id: uuid.UUID | None = None
    monitor_name: str | None = None
    monitor_url: str | None = None

    @property
    def alert_monitor(self) -> AlertMonitor | None:
        """The monitor as alerts show it, as resolved when the watch started."""
        if self.monitor_id is None or self.monitor_name is None or self.monitor_url is None:
            return None
        return AlertMonitor(self.monitor_id, self.monitor_name, self.monitor_url)


def _invalid_entry(position: int, reason: str) -> ConfigurationError:
    return ConfigurationError(
        f"{_SETTING} entry {position} {reason}: use path:format or path:format:monitor_name, "
        f"with format one of {', '.join(sorted(_FORMATS))}."
    )


def _parse_entry(entry: str, position: int) -> WatchSpec:
    """Split one entry from the right, so a Windows drive letter (``C:\\...``) stays in the path."""
    parts = [part.strip() for part in entry.split(":")]
    if len(parts) >= 3 and parts[-2] in _FORMATS:
        path, fmt, monitor = ":".join(parts[:-2]), parts[-2], parts[-1]
        if not _MONITOR_NAME.fullmatch(monitor):
            raise _invalid_entry(position, "has an invalid monitor name")
    elif len(parts) >= 2 and parts[-1] in _FORMATS:
        path, fmt, monitor = ":".join(parts[:-1]), parts[-1], None
    else:
        raise _invalid_entry(position, "has no valid format")
    if not path.strip():
        raise _invalid_entry(position, "has an empty path")
    return WatchSpec(Path(path.strip()), LogFormat(fmt), monitor)


def parse_watch_paths(raw: str) -> tuple[WatchSpec, ...]:
    """Parse ``PULSEOPS_WATCH_PATHS``: comma-separated ``path:format[:monitor_name]`` entries.

    Blank entries are ignored, so ``""`` means no watching. A malformed entry or a path listed
    twice raises ``ConfigurationError`` (CLI exit 78).
    """
    specs: list[WatchSpec] = []
    seen: set[Path] = set()
    for position, entry in enumerate(raw.split(","), start=1):
        if not entry.strip():
            continue
        spec = _parse_entry(entry, position)
        if spec.path in seen:
            raise _invalid_entry(position, "repeats a path that is already watched")
        seen.add(spec.path)
        specs.append(spec)
    return tuple(specs)


async def resolve_watch_targets(
    specs: Sequence[WatchSpec], monitors: MonitorService
) -> list[WatchTarget]:
    """Resolve each spec's monitor name to its id; an unknown name raises ``NotFoundError``."""
    targets: list[WatchTarget] = []
    for spec in specs:
        if spec.monitor is None:
            targets.append(WatchTarget(spec.path, spec.fmt))
            continue
        monitor = await monitors.get_by_name(spec.monitor)
        targets.append(WatchTarget(spec.path, spec.fmt, monitor.id, monitor.name, monitor.url))
    return targets


@dataclass(frozen=True, slots=True)
class FileIdentity:
    """What makes a file the same file across polls: its device and inode numbers."""

    device: int
    inode: int


def file_identity(stat: os.stat_result) -> FileIdentity | None:
    """The identity of a stat result; ``None`` where the filesystem reports no inode (0).

    On Windows ``st_dev`` is the volume serial number and ``st_ino`` the file index, both
    filled by ``os.fstat`` on an open handle; some network shares and FAT volumes report 0.
    """
    if stat.st_ino == 0:
        return None
    return FileIdentity(stat.st_dev, stat.st_ino)


@dataclass(frozen=True, slots=True)
class SavedOffset:
    """A watch's persisted position: the file identity it was read from and the byte offset.

    ``offset`` is the end of the last handled line (or the start position), never inside an
    unfinished trailing line that is still buffered.
    """

    identity: FileIdentity | None
    offset: int


class OffsetStore(Protocol):
    """Where a watcher loads and saves its position (``LogWatchOffsetService``, ADR-15)."""

    async def load(self, path_key: str) -> SavedOffset | None:
        """Return the saved position of ``path_key``, or ``None`` if there is none."""
        ...

    async def save(self, path_key: str, saved: SavedOffset, monitor_id: uuid.UUID | None) -> None:
        """Store ``saved`` as the position of ``path_key``."""
        ...


def watch_path_key(path: Path) -> str:
    """The key a watched file's offset is saved under: its absolute, case-normalised path.

    Symlinks are not resolved, so the key names the configured path even when a symlink is
    repointed. A key longer than ``MAX_PATH_KEY_LENGTH`` raises ``ConfigurationError``.
    """
    key = os.path.normcase(os.path.normpath(path.absolute()))
    if len(key) > MAX_PATH_KEY_LENGTH:
        raise ConfigurationError(
            f"{_SETTING} path {path.name!r} is longer than {MAX_PATH_KEY_LENGTH} characters "
            "once made absolute, so its offset cannot be saved."
        )
    return key


class _Discard(enum.Enum):
    """What to do with bytes up to the next newline."""

    NONE = enum.auto()
    # The tail of a line that started before the watch began: drop it silently.
    PARTIAL = enum.auto()
    # The rest of an over-long line: drop it, then hand the kept prefix to the engine.
    OVERSIZED = enum.auto()


class LogTailer:
    """Read the complete lines appended to one file since the last read (synchronous I/O).

    Tracks the byte offset and the file identity. A changed identity (rotation by rename) or
    a size below the offset (truncation, ``copytruncate``) restarts from byte 0 and drops any
    buffered partial line. An unfinished trailing line is buffered until its newline arrives.
    ``committed_offset`` is the position that is safe to persist: every byte before it has been
    handed out or deliberately skipped, and none of the buffered line. Call the methods through
    ``asyncio.to_thread`` from async code.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self.offset = 0
        self.identity: FileIdentity | None = None
        self._committed = 0
        self._pending = b""
        self._discard = _Discard.NONE

    @property
    def pending_bytes(self) -> int:
        """How many bytes of an unfinished trailing line are buffered."""
        return len(self._pending)

    @property
    def committed_offset(self) -> int:
        """The end of the last line handed out (or skipped), never inside a buffered line."""
        return self._committed

    @property
    def position(self) -> SavedOffset:
        """The position to persist: the file identity and ``committed_offset``."""
        return SavedOffset(self.identity, self._committed)

    def start(self, *, from_beginning: bool = False) -> WatchStartMode:
        """Start at the current end of the file, or at byte 0 with ``from_beginning``.

        Starting at the end of a file whose last line is unfinished skips the rest of that
        line, so it never reaches a parser as a fragment. A missing file is watched from
        byte 0 once it appears. Returns where reading starts.
        """
        self._reset_buffer()
        try:
            with self.path.open("rb") as handle:
                stat = os.fstat(handle.fileno())
                self.identity = file_identity(stat)
                self.offset = 0 if from_beginning else stat.st_size
                self._skip_partial_line(handle)
        except FileNotFoundError:
            self.identity = None
            self.offset = self._committed = 0
            return WatchStartMode.MISSING
        self._committed = self.offset
        return WatchStartMode.BEGINNING if from_beginning else WatchStartMode.END

    def resume(self, saved: SavedOffset | None) -> WatchStartMode:
        """Start from ``saved`` when it still applies, else as the rules of §12.5 say.

        * No saved position: the end of the file, as :meth:`start`.
        * Same identity (or one side unknown) and the file is at least ``saved.offset`` long:
          resume there, so lines written while nobody watched are read on the first poll.
        * A new identity (rotation) or a shorter file (truncation): byte 0, logged as
          ``watch.rotated`` / ``watch.truncated``.
        * A missing file keeps the saved position; :meth:`read` checks identity and size once
          the file is back.

        A saved offset inside a line (a start in the middle of a pre-existing line) skips the
        rest of that line, exactly as the first start did.
        """
        if saved is None:
            return self.start()
        self._reset_buffer()
        try:
            with self.path.open("rb") as handle:
                stat = os.fstat(handle.fileno())
                identity = file_identity(stat)
                if (
                    saved.identity is not None
                    and identity is not None
                    and identity != saved.identity
                ):
                    mode = WatchStartMode.ROTATED
                elif stat.st_size < saved.offset:
                    mode = WatchStartMode.TRUNCATED
                else:
                    mode = WatchStartMode.SAVED
                self.identity = identity
                self.offset = saved.offset if mode is WatchStartMode.SAVED else 0
                self._skip_partial_line(handle)
        except FileNotFoundError:
            self.identity = saved.identity
            self.offset = self._committed = saved.offset
            return WatchStartMode.MISSING
        self._committed = self.offset
        if mode is not WatchStartMode.SAVED:
            self._log_restart(f"watch.{mode.value}", saved.offset, 0)
        return mode

    def _reset_buffer(self) -> None:
        self._pending = b""
        self._discard = _Discard.NONE

    def _skip_partial_line(self, handle: io.BufferedReader) -> None:
        """Skip the rest of the line ``offset`` points into, if it is not a line start."""
        if self.offset > 0:
            handle.seek(self.offset - 1)
            if handle.read(1) != b"\n":
                self._discard = _Discard.PARTIAL

    def read(self, max_bytes: int) -> bytes:
        """Return the new complete lines (each ending in ``\\n``), or ``b""`` if there are none.

        Reads at most ``max_bytes`` minus the buffered partial line (but at least
        ``MIN_READ_BYTES``), so a burst is audited over several polls. A missing file
        returns ``b""``. Any other ``OSError`` propagates and leaves the state unchanged.
        """
        try:
            handle = self.path.open("rb")
        except FileNotFoundError:
            return b""
        with handle:
            stat = os.fstat(handle.fileno())
            identity = file_identity(stat)
            if self.identity is not None and identity is not None and identity != self.identity:
                self._restart("watch.rotated")
            elif stat.st_size < self.offset:
                self._restart("watch.truncated")
            self.identity = identity
            budget = max(max_bytes - len(self._pending), MIN_READ_BYTES)
            size = min(stat.st_size - self.offset, budget)
            if size <= 0:
                return b""
            handle.seek(self.offset)
            chunk = handle.read(size)
        self.offset += len(chunk)
        return self._complete_lines(chunk)

    def _restart(self, event: str) -> None:
        self._log_restart(event, self.offset, len(self._pending))
        self.offset = self._committed = 0
        self._reset_buffer()

    def _log_restart(self, event: str, offset: int, dropped_partial_bytes: int) -> None:
        log_event(
            logger,
            event,
            level=logging.WARNING,
            path=str(self.path),
            offset=offset,
            dropped_partial_bytes=dropped_partial_bytes,
        )

    def _complete_lines(self, chunk: bytes) -> bytes:
        """Join ``chunk`` to the buffered partial line; keep the new unfinished tail."""
        prefix = b""
        if self._discard is not _Discard.NONE:
            newline = chunk.find(b"\n")
            if newline == -1:
                return b""
            if self._discard is _Discard.OVERSIZED:
                prefix = self._pending + b"\n"
            self._pending = b""
            self._discard = _Discard.NONE
            chunk = chunk[newline + 1 :]
        data = self._pending + chunk
        end = data.rfind(b"\n") + 1
        complete, tail = data[:end], data[end:]
        # `data` is the file's bytes right up to `offset`: all but the unfinished tail is handled.
        self._committed = self.offset - len(tail)
        if len(tail) > MAX_PENDING_BYTES - 1:
            self._discard = _Discard.OVERSIZED
            tail = tail[:MAX_PENDING_BYTES]
        self._pending = tail
        return prefix + complete


class LogWatcher:
    """Audit the complete lines appended to one log file, one batch per poll (§12.5)."""

    def __init__(
        self,
        audits: AuditService,
        target: WatchTarget,
        *,
        max_bytes: int,
        sleep: Sleep = asyncio.sleep,
        alerts: AlertQueue | None = None,
        offsets: OffsetStore | None = None,
    ) -> None:
        self.target = target
        self.tailer = LogTailer(target.path)
        self._audits = audits
        self._max_bytes = max_bytes
        self._sleep = sleep
        self._alerts = alerts  # None: no webhook, so no alerts
        self._offsets = offsets
        self._path_key: str | None = None
        self._saved: SavedOffset | None = None

    async def start(self, *, from_beginning: bool = False) -> WatchStartMode:
        """Position the tailer and log ``watch.started`` with where reading starts.

        Without an offset store: the end of the file, or byte 0 with ``from_beginning``. With
        one: the saved position when it still applies, byte 0 after a rotation or truncation,
        and the end of the file when nothing was saved yet (§12.5); the start position is then
        saved at once, so a crash before the first batch does not lose the lines written since.
        A file that exists but cannot be read (a directory, no permission) raises
        ``ConfigurationError``: a watch that could never work fails at startup, not silently.
        """
        try:
            if self._offsets is None:
                mode = await asyncio.to_thread(self.tailer.start, from_beginning=from_beginning)
            else:
                self._path_key = watch_path_key(self.target.path)
                self._saved = await self._offsets.load(self._path_key)
                mode = await asyncio.to_thread(self.tailer.resume, self._saved)
        except OSError as exc:
            raise ConfigurationError(
                f"Cannot read the watched log file {self.target.path.name!r} "
                f"({type(exc).__name__})."
            ) from None
        log_event(
            logger,
            "watch.started",
            path=str(self.target.path),
            log_format=self.target.fmt.value,
            monitor_id=str(self.target.monitor_id) if self.target.monitor_id else None,
            offset=self.tailer.offset,
            start=mode.value,
        )
        await self._save_position()
        return mode

    async def poll_once(self) -> AuditReportRead | None:
        """Audit the new complete lines, if any; return the completed report.

        Returns ``None`` when there is nothing new or the batch failed. A failure (unreadable
        file, rejected or failed audit) is logged as a warning and never raised, so the
        watcher keeps going. ``CancelledError`` still propagates. A completed report with
        ``max_severity`` ``warning`` or ``critical`` is saved together with its alert (§8.6).

        With an offset store, the position is saved only once the batch is handled (audited,
        rejected or failed), so a crash or cancellation mid-batch re-reads it after a restart.
        """
        path = str(self.target.path)
        try:
            batch = await asyncio.to_thread(self.tailer.read, self._max_bytes)
        except OSError as exc:
            log_event(
                logger,
                "watch.read_error",
                level=logging.WARNING,
                path=path,
                error_class=type(exc).__name__,
                errno=exc.errno,
            )
            return None
        if batch:
            report = await self._audit(batch)
        else:
            report = None
        # The batch is handled (or there was none): only now may the position move past it.
        await self._save_position()
        if report is None:
            return None
        log_event(
            logger,
            "watch.audited",
            path=path,
            report_id=str(report.id),
            batch_bytes=len(batch),
            lines_total=report.lines_total,
            max_severity=report.max_severity.value,
        )
        return report

    async def _queue_alert(self, session: AsyncSession, report: AuditReportRead) -> None:
        """Queue the report's alert, if it deserves one, in the report's own transaction."""
        alert = audit_alert(report, self.target.alert_monitor)
        if alert is not None and self._alerts is not None:
            await self._alerts.enqueue(session, alert)

    async def _audit(self, batch: bytes) -> AuditReportRead | None:
        """Audit one batch; log and swallow a rejected or failed audit (§12.5), never retried."""
        path = str(self.target.path)
        try:
            return await self._audits.run_audit(
                io.BytesIO(batch),
                path,
                self.target.fmt,
                monitor_id=self.target.monitor_id,
                max_bytes=self._max_bytes,
                on_completed=self._queue_alert,
            )
        except AuditRejectedError as exc:
            log_event(
                logger,
                "watch.rejected",
                level=logging.WARNING,
                path=path,
                report_id=str(exc.report_id),
                batch_bytes=len(batch),
            )
        except PulseOpsError as exc:
            log_event(
                logger,
                "watch.failed",
                level=logging.WARNING,
                path=path,
                code=exc.code,
                batch_bytes=len(batch),
            )
        return None

    async def _save_position(self) -> None:
        """Persist the tailer's position if it moved since the last save (offset store only).

        A failed save (the database is unavailable) logs ``watch.offset_save_failed`` and is
        retried after the next poll; it never stops the watcher.
        """
        if self._offsets is None or self._path_key is None:
            return
        position = self.tailer.position
        if position == self._saved:
            return
        try:
            await self._offsets.save(self._path_key, position, self.target.monitor_id)
        except PulseOpsError as exc:
            log_event(
                logger,
                "watch.offset_save_failed",
                level=logging.WARNING,
                path=str(self.target.path),
                code=exc.code,
                offset=position.offset,
            )
            return
        self._saved = position

    async def run(
        self,
        stop: asyncio.Event,
        *,
        interval: float = DEFAULT_INTERVAL_SECONDS,
        on_report: ReportCallback | None = None,
    ) -> None:
        """Poll every ``interval`` seconds until ``stop`` is set, then poll one last time.

        The last poll audits the complete lines written before the stop, so a clean shutdown
        loses only an unfinished trailing line. ``on_report`` sees each completed report.
        """
        while not stop.is_set():
            await self._poll(on_report)
            await self._wait(stop, interval)
        await self._poll(on_report)
        log_event(logger, "watch.stopped", path=str(self.target.path), offset=self.tailer.offset)

    async def _poll(self, on_report: ReportCallback | None) -> None:
        report = await self.poll_once()
        if report is not None and on_report is not None:
            on_report(report)

    async def _wait(self, stop: asyncio.Event, interval: float) -> None:
        """Sleep for ``interval``, waking early when ``stop`` is set."""
        sleeper = asyncio.ensure_future(self._sleep(interval))
        stopper = asyncio.ensure_future(stop.wait())
        try:
            await asyncio.wait({sleeper, stopper}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            sleeper.cancel()
            stopper.cancel()
            await asyncio.wait({sleeper, stopper})
