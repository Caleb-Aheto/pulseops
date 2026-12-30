"""ORM models. Runtime-state columns on Monitor are written only by the probe pipeline."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, CheckConstraint, Float, ForeignKey, Index, String, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from pulseops.core.clock import utcnow
from pulseops.db.base import Base, JSONType, TimestampMixin, str_enum
from pulseops.domain.enums import (
    AlertDeliveryStatus,
    AlertEvent,
    AuditStatus,
    HttpMethod,
    IncidentStatus,
    LogFormat,
    MonitorStatus,
    ProbeOutcome,
    ProbeTrigger,
    Severity,
    TlsAlertLevel,
)


class Monitor(TimestampMixin, Base):
    """A synthetic HTTP check: its configuration plus its runtime state (ARCHITECTURE §6.4)."""

    __tablename__ = "monitors"
    __table_args__ = (
        CheckConstraint("interval_seconds BETWEEN 10 AND 86400", name="interval_range"),
        CheckConstraint(
            "timeout_seconds > 0 AND timeout_seconds < interval_seconds",
            name="timeout_below_interval",
        ),
        CheckConstraint("failure_threshold BETWEEN 1 AND 10", name="failure_threshold_range"),
        CheckConstraint("recovery_threshold BETWEEN 1 AND 10", name="recovery_threshold_range"),
        CheckConstraint(
            "reopen_cooldown_seconds BETWEEN 0 AND 86400", name="reopen_cooldown_range"
        ),
        CheckConstraint("consecutive_failures >= 0", name="consecutive_failures_nonneg"),
        CheckConstraint("consecutive_successes >= 0", name="consecutive_successes_nonneg"),
    )

    # --- configuration (written by MonitorService) ---------------------------------
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    url: Mapped[str] = mapped_column(String(2048))
    method: Mapped[HttpMethod] = mapped_column(
        str_enum(HttpMethod, "http_method"), default=HttpMethod.GET
    )
    expected_status_codes: Mapped[list[int]] = mapped_column(JSONType, default=lambda: [200])
    keyword: Mapped[str | None] = mapped_column(String(256))
    interval_seconds: Mapped[int] = mapped_column(default=60)
    timeout_seconds: Mapped[float] = mapped_column(Float, default=10.0)
    follow_redirects: Mapped[bool] = mapped_column(default=True)
    verify_tls: Mapped[bool] = mapped_column(default=True)
    failure_threshold: Mapped[int] = mapped_column(default=3)
    recovery_threshold: Mapped[int] = mapped_column(default=2)
    reopen_cooldown_seconds: Mapped[int] = mapped_column(default=300)
    enabled: Mapped[bool] = mapped_column(default=True, index=True)

    # --- runtime state (written ONLY by ProbeService; single-writer rule) ----------
    status: Mapped[MonitorStatus] = mapped_column(
        str_enum(MonitorStatus, "monitor_status"), default=MonitorStatus.UNKNOWN
    )
    consecutive_failures: Mapped[int] = mapped_column(default=0)
    consecutive_successes: Mapped[int] = mapped_column(default=0)
    last_probe_at: Mapped[datetime | None]
    last_status_change_at: Mapped[datetime | None]
    # The leaf TLS certificate of an https target (ARCHITECTURE §7.3).
    tls_expires_at: Mapped[datetime | None]
    tls_alert_level: Mapped[TlsAlertLevel] = mapped_column(
        str_enum(TlsAlertLevel, "tls_alert_level"),
        default=TlsAlertLevel.NONE,
        server_default=TlsAlertLevel.NONE.value,
    )

    probe_runs: Mapped[list["ProbeRun"]] = relationship(
        back_populates="monitor", lazy="raise", passive_deletes=True
    )
    incidents: Mapped[list["Incident"]] = relationship(
        back_populates="monitor", lazy="raise", passive_deletes=True
    )


class ProbeRun(Base):
    """One executed probe of a monitor and its classified outcome."""

    __tablename__ = "probe_runs"
    __table_args__ = (
        Index(None, "monitor_id", "started_at"),
        # Covers the overview's window statistics (§8.5), so they never read the table rows.
        Index(None, "monitor_id", "trigger", "started_at", "outcome", "duration_ms"),
        CheckConstraint("duration_ms >= 0", name="duration_nonneg"),
        CheckConstraint("attempts >= 1", name="attempts_positive"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    monitor_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("monitors.id", ondelete="CASCADE"))
    trigger: Mapped[ProbeTrigger] = mapped_column(
        str_enum(ProbeTrigger, "probe_trigger"), default=ProbeTrigger.SCHEDULED
    )
    started_at: Mapped[datetime]
    finished_at: Mapped[datetime]
    duration_ms: Mapped[int]  # duration of the FINAL attempt
    outcome: Mapped[ProbeOutcome] = mapped_column(str_enum(ProbeOutcome, "probe_outcome"))
    status_code: Mapped[int | None]
    error_type: Mapped[str | None] = mapped_column(String(64))
    error_message: Mapped[str | None] = mapped_column(String(1024))
    response_bytes: Mapped[int | None]
    attempts: Mapped[int] = mapped_column(default=1)

    monitor: Mapped[Monitor] = relationship(back_populates="probe_runs", lazy="raise")


class Incident(Base):
    """A period of downtime for a monitor; at most one is OPEN per monitor (I1)."""

    __tablename__ = "incidents"
    __table_args__ = (
        # At most one OPEN incident per monitor, enforced by the database.
        Index(
            "uq_incidents_one_open_per_monitor",
            "monitor_id",
            unique=True,
            sqlite_where=text("status = 'open'"),
            postgresql_where=text("status = 'open'"),
        ),
        Index(None, "status", "opened_at"),
        CheckConstraint(
            "(status = 'open' AND resolved_at IS NULL)"
            " OR (status = 'resolved' AND resolved_at IS NOT NULL)",
            name="resolved_at_matches_status",
        ),
        CheckConstraint("reopen_count >= 0", name="reopen_count_nonneg"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    monitor_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("monitors.id", ondelete="CASCADE"), index=True
    )
    status: Mapped[IncidentStatus] = mapped_column(
        str_enum(IncidentStatus, "incident_status"), default=IncidentStatus.OPEN
    )
    title: Mapped[str] = mapped_column(String(256))
    opened_at: Mapped[datetime]
    resolved_at: Mapped[datetime | None]
    acknowledged_at: Mapped[datetime | None]
    reopen_count: Mapped[int] = mapped_column(default=0)
    failed_probe_count: Mapped[int] = mapped_column(default=0)
    last_error: Mapped[str | None] = mapped_column(String(1024))
    # Indexed: without them, pruning a probe run scans every incident for its SET NULL (§13).
    opening_probe_run_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("probe_runs.id", ondelete="SET NULL"), index=True
    )
    resolving_probe_run_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("probe_runs.id", ondelete="SET NULL"), index=True
    )

    monitor: Mapped[Monitor] = relationship(back_populates="incidents", lazy="raise")


class AuditReport(Base):
    """The persisted result of one log audit run (ARCHITECTURE §12)."""

    __tablename__ = "audit_reports"
    __table_args__ = (
        Index(None, "created_at"),
        Index(None, "status", "created_at"),
        CheckConstraint(
            "lines_parsed + lines_rejected <= lines_total", name="line_counts_consistent"
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    monitor_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("monitors.id", ondelete="SET NULL"), index=True
    )
    source_name: Mapped[str] = mapped_column(String(255))  # basename only, never a full path
    source_sha256: Mapped[str] = mapped_column(String(64), index=True)
    source_bytes: Mapped[int]
    log_format: Mapped[LogFormat] = mapped_column(str_enum(LogFormat, "log_format"))
    status: Mapped[AuditStatus] = mapped_column(
        str_enum(AuditStatus, "audit_status"), default=AuditStatus.RUNNING
    )
    max_severity: Mapped[Severity] = mapped_column(
        str_enum(Severity, "severity"), default=Severity.NONE, index=True
    )
    lines_total: Mapped[int] = mapped_column(default=0)
    lines_parsed: Mapped[int] = mapped_column(default=0)
    lines_rejected: Mapped[int] = mapped_column(default=0)
    window_start: Mapped[datetime | None]
    window_end: Mapped[datetime | None]
    summary: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    findings: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    error_message: Mapped[str | None] = mapped_column(String(1024))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    completed_at: Mapped[datetime | None]


class AlertDelivery(Base):
    """One webhook alert delivery, written once when it ends (ARCHITECTURE §8.6, ADR-13).

    Never holds the webhook URL: ``error_summary`` is built from status codes and error classes
    only, then scrubbed of the URL's parts.
    """

    __tablename__ = "alert_deliveries"
    __table_args__ = (
        Index(None, "created_at"),
        Index(None, "status", "created_at"),
        CheckConstraint("attempts >= 1", name="attempts_positive"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    event_type: Mapped[AlertEvent] = mapped_column(str_enum(AlertEvent, "alert_event"))
    severity: Mapped[Severity] = mapped_column(str_enum(Severity, "severity"))
    title: Mapped[str] = mapped_column(String(256))
    # SET NULL: deleting a monitor keeps its deliveries, still named by the snapshot below.
    monitor_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("monitors.id", ondelete="SET NULL"), index=True
    )
    monitor_name: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[AlertDeliveryStatus] = mapped_column(
        str_enum(AlertDeliveryStatus, "alert_delivery_status")
    )
    attempts: Mapped[int]
    http_status: Mapped[int | None]  # the final attempt's HTTP status, if it got an answer
    error_summary: Mapped[str | None] = mapped_column(String(512))
    created_at: Mapped[datetime]
    completed_at: Mapped[datetime]


class AlertOutbox(Base):
    """One webhook alert not delivered yet (ARCHITECTURE §8.6, ADR-18).

    Written in the transaction of the incident, TLS change or audit report it announces, and
    deleted in the one that writes its ``alert_deliveries`` row. ``next_attempt_at`` is when it is
    due, and while an attempt runs, when that attempt's claim expires. No foreign key: the payload
    is a snapshot, so deleting the monitor does not stop its alert. Never holds the webhook URL.
    """

    __tablename__ = "alert_outbox"
    __table_args__ = (
        # Finds a monitor's older alerts, which go first.
        Index(None, "monitor_id", "created_at"),
        CheckConstraint("attempts >= 0", name="attempts_nonneg"),
    )

    # Becomes the id of the `alert_deliveries` row; receivers get it as the payload's `id`.
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    event_type: Mapped[AlertEvent] = mapped_column(str_enum(AlertEvent, "alert_event"))
    severity: Mapped[Severity] = mapped_column(str_enum(Severity, "severity"))
    title: Mapped[str] = mapped_column(String(256))
    monitor_id: Mapped[uuid.UUID | None]
    monitor_name: Mapped[str | None] = mapped_column(String(64))
    payload: Mapped[dict[str, Any]] = mapped_column(JSONType)
    attempts: Mapped[int] = mapped_column(default=0)
    next_attempt_at: Mapped[datetime]
    last_http_status: Mapped[int | None]
    last_error: Mapped[str | None] = mapped_column(String(512))
    created_at: Mapped[datetime]


class LogWatchOffset(Base):
    """The persisted read position of one watched log file (ARCHITECTURE §12.5, ADR-15).

    One row per ``PULSEOPS_WATCH_PATHS`` file, written by the worker only after a batch is
    handled. ``byte_offset`` never passes an unfinished trailing line. The file identity is
    stored as decimal strings (Windows file ids can exceed a signed 64-bit integer) and is
    ``NULL`` on filesystems that report no inode.
    """

    __tablename__ = "log_watch_offsets"
    __table_args__ = (
        CheckConstraint("byte_offset >= 0", name="byte_offset_nonneg"),
        CheckConstraint(
            "(file_device IS NULL AND file_inode IS NULL)"
            " OR (file_device IS NOT NULL AND file_inode IS NOT NULL)",
            name="file_identity_complete",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    # os.path.normcase(os.path.abspath(<configured path>)): no symlink resolution (§12.5).
    path_key: Mapped[str] = mapped_column(String(1024), unique=True)
    file_device: Mapped[str | None] = mapped_column(String(40))  # st_dev, decimal
    file_inode: Mapped[str | None] = mapped_column(String(40))  # st_ino, decimal
    byte_offset: Mapped[int] = mapped_column(BigInteger)
    # SET NULL: deleting the watch's monitor keeps the position.
    monitor_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("monitors.id", ondelete="SET NULL"), index=True
    )
    updated_at: Mapped[datetime]


class WorkerHeartbeat(Base):
    """When the worker last reported (ARCHITECTURE §8.7, ADR-16): at most one row, ``id = 1``."""

    __tablename__ = "worker_heartbeats"
    __table_args__ = (CheckConstraint("id = 1", name="single_row"),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    last_seen_at: Mapped[datetime]
    # Whether that worker has PULSEOPS_ALERT_WEBHOOK_URL set; NULL: it did not say (older version).
    alert_webhook_configured: Mapped[bool | None]
