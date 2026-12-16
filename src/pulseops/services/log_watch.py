"""Live log watching: tail a file and audit each batch of new complete lines (ARCHITECTURE §12.5).

The tailer polls with the standard library only (``os.fstat`` file identity plus a byte
offset), so it behaves the same on Linux, Windows and container bind mounts, where change
notifications are unreliable. It reopens the file on every poll and never holds it open
between polls, so log rotation on Windows is not blocked by an open handle.

Each poll that finds new complete lines hands exactly those bytes to
:meth:`AuditService.run_audit`, which persists an ordinary ``AuditReport``. A failed batch is
logged and dropped, never retried, and the watcher keeps going. A completed report whose
``max_severity`` is ``warning`` or ``critical`` is also handed to the ``AlertNotifier``
(§8.6), which never blocks the watcher.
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
from typing import Final

from pulseops.audit.engine import MAX_LINE_BYTES
from pulseops.core.errors import AuditRejectedError, ConfigurationError, PulseOpsError
from pulseops.core.logging import log_event
from pulseops.domain.enums import LogFormat
from pulseops.schemas.audits import AuditReportRead
from pulseops.services.alerts import AlertMonitor, AlertNotifier, NullNotifier, audit_alert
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
    """The identity of a stat result; ``None`` where the filesystem reports no inode (0)."""
    if stat.st_ino == 0:
        return None
    return FileIdentity(stat.st_dev, stat.st_ino)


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
    Call the methods through ``asyncio.to_thread`` from async code.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self.offset = 0
        self.identity: FileIdentity | None = None
        self._pending = b""
        self._discard = _Discard.NONE

    @property
    def pending_bytes(self) -> int:
        """How many bytes of an unfinished trailing line are buffered."""
        return len(self._pending)

    def start(self, *, from_beginning: bool = False) -> None:
        """Start at the current end of the file, or at byte 0 with ``from_beginning``.

        Starting at the end of a file whose last line is unfinished skips the rest of that
        line, so it never reaches a parser as a fragment. A missing file is watched from
        byte 0 once it appears.
        """
        self._pending = b""
        self._discard = _Discard.NONE
        try:
            with self.path.open("rb") as handle:
                stat = os.fstat(handle.fileno())
                self.identity = file_identity(stat)
                self.offset = 0 if from_beginning else stat.st_size
                if self.offset > 0:
                    handle.seek(self.offset - 1)
                    if handle.read(1) != b"\n":
                        self._discard = _Discard.PARTIAL
        except FileNotFoundError:
            self.identity = None
            self.offset = 0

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
        log_event(
            logger,
            event,
            level=logging.WARNING,
            path=str(self.path),
            offset=self.offset,
            dropped_partial_bytes=len(self._pending),
        )
        self.offset = 0
        self._pending = b""
        self._discard = _Discard.NONE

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
        notifier: AlertNotifier | None = None,
    ) -> None:
        self.target = target
        self.tailer = LogTailer(target.path)
        self._audits = audits
        self._max_bytes = max_bytes
        self._sleep = sleep
        self._notifier: AlertNotifier = notifier if notifier is not None else NullNotifier()

    async def start(self, *, from_beginning: bool = False) -> None:
        """Position the tailer at the end of the file (or at byte 0) and log ``watch.started``.

        A file that exists but cannot be read (a directory, no permission) raises
        ``ConfigurationError``: a watch that could never work fails at startup, not silently.
        """
        try:
            await asyncio.to_thread(self.tailer.start, from_beginning=from_beginning)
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
        )

    async def poll_once(self) -> AuditReportRead | None:
        """Audit the new complete lines, if any; return the completed report.

        Returns ``None`` when there is nothing new or the batch failed. A failure (unreadable
        file, rejected or failed audit) is logged as a warning and never raised, so the
        watcher keeps going. ``CancelledError`` still propagates. A completed report with
        ``max_severity`` ``warning`` or ``critical`` is handed to the notifier (§8.6).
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
        if not batch:
            return None
        try:
            report = await self._audits.run_audit(
                io.BytesIO(batch),
                path,
                self.target.fmt,
                monitor_id=self.target.monitor_id,
                max_bytes=self._max_bytes,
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
            return None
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
        log_event(
            logger,
            "watch.audited",
            path=path,
            report_id=str(report.id),
            batch_bytes=len(batch),
            lines_total=report.lines_total,
            max_severity=report.max_severity.value,
        )
        alert = audit_alert(report, self.target.alert_monitor)
        if alert is not None:
            self._notifier.notify(alert)
        return report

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
