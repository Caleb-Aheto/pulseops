"""Enumerations shared by every layer. Values are persisted: never rename a value."""

import enum


class HttpMethod(enum.StrEnum):
    """HTTP method a monitor probes with."""

    GET = "GET"
    HEAD = "HEAD"


class MonitorStatus(enum.StrEnum):
    """Observed health of a monitor."""

    UNKNOWN = "unknown"  # never probed, or no open incident and no success since reset
    UP = "up"
    DOWN = "down"  # invariant: DOWN <=> an OPEN incident exists


class ProbeTrigger(enum.StrEnum):
    """What started a probe run."""

    SCHEDULED = "scheduled"
    MANUAL = "manual"


class ProbeOutcome(enum.StrEnum):
    """Classified result of a probe run (ARCHITECTURE §7.2)."""

    SUCCESS = "success"  # response received and every assertion passed
    FAILURE = "failure"  # response received, an assertion failed
    TIMEOUT = "timeout"  # deadline exceeded on the final attempt
    ERROR = "error"  # transport/TLS/DNS/internal error on the final attempt


class IncidentStatus(enum.StrEnum):
    """Lifecycle state of an incident (ARCHITECTURE §8.1)."""

    OPEN = "open"
    RESOLVED = "resolved"


class LogFormat(enum.StrEnum):
    """Supported log formats for the audit engine (ARCHITECTURE §12.2)."""

    JSONL = "jsonl"
    NGINX_COMBINED = "nginx_combined"


class AuditStatus(enum.StrEnum):
    """Lifecycle state of an audit report."""

    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class UptimeWindow(enum.StrEnum):
    """Telemetry window ending now (ARCHITECTURE §8.5, §10 row 12)."""

    ONE_HOUR = "1h"
    ONE_DAY = "24h"
    SEVEN_DAYS = "7d"
    THIRTY_DAYS = "30d"


class Severity(enum.StrEnum):
    """Severity of an audit finding, ordered from least to most severe."""

    NONE = "none"
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class TlsAlertLevel(enum.StrEnum):
    """How close a monitor's TLS certificate is to expiry, least to most severe (§7.3)."""

    NONE = "none"  # more than 14 days left, or no certificate known
    WARNING = "warning"  # 14 days or less
    CRITICAL = "critical"  # 7 days or less
    EXPIRED = "expired"  # expired


class AlertEvent(enum.StrEnum):
    """What an outbound webhook alert reports (§8.6); persisted as ``alert_deliveries.event_type``."""

    INCIDENT_OPENED = "incident.opened"
    INCIDENT_REOPENED = "incident.reopened"
    INCIDENT_RESOLVED = "incident.resolved"
    AUDIT_FINDINGS = "audit.findings"
    TLS_EXPIRY = "tls.expiry"
    TEST = "alert.test"  # a harmless test sent on demand (API, CLI, dashboard)


class AlertDeliveryStatus(enum.StrEnum):
    """How one webhook delivery ended, after its retries (ARCHITECTURE §8.6)."""

    DELIVERED = "delivered"  # the webhook answered 2xx
    FAILED = "failed"  # attempts exhausted, a non-retryable answer, or abandoned at shutdown


class SystemStatus(enum.StrEnum):
    """Overall state on the public status page (ARCHITECTURE §10.3); never persisted."""

    OPERATIONAL = "operational"  # at least one is up, none is down, and the checks are current
    DEGRADED = "degraded"  # some listed monitors are down, at least one is up
    MAJOR_OUTAGE = "major_outage"  # at least one listed monitor is down and none is up
    UNKNOWN = "unknown"  # none is down, but nothing current shows that all is well (§8.7)


class WorkerState(enum.StrEnum):
    """What the worker's heartbeat says about it (ARCHITECTURE §8.7); never persisted."""

    OK = "ok"  # a heartbeat within the last 60 s
    STALE = "stale"  # the latest heartbeat is older than that
    NEVER = "never"  # no worker has reported to this database yet


class WatchStartMode(enum.StrEnum):
    """Where a live log watch started reading (ARCHITECTURE §12.5); never persisted."""

    END = "end"  # no saved offset: the current end of the file
    BEGINNING = "beginning"  # byte 0 on request (`audit watch --from-beginning`)
    SAVED = "saved"  # the saved offset: same file identity and the file is not shorter
    ROTATED = "rotated"  # a saved offset, but a new file identity: byte 0
    TRUNCATED = "truncated"  # a saved offset, but the file is now shorter: byte 0
    MISSING = "missing"  # the file does not exist yet: read once it appears
