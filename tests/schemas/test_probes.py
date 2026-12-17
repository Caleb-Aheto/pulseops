"""Tests for the telemetry response models (ARCHITECTURE §10, §11)."""

import json
import uuid
from datetime import UTC, datetime, timedelta

from pulseops.domain.enums import HttpMethod, MonitorStatus, TlsAlertLevel, UptimeWindow
from pulseops.schemas.monitors import MonitorDetail, MonitorRead
from pulseops.schemas.probes import LatencyPercentiles, UptimeRead

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def _uptime(latency: LatencyPercentiles | None) -> UptimeRead:
    return UptimeRead(
        monitor_id=uuid.uuid4(),
        window=UptimeWindow.ONE_DAY,
        start=NOW - timedelta(hours=24),
        end=NOW,
        total_probes=3,
        successful_probes=2,
        uptime_pct=66.667,
        latency_ms=latency,
        incident_count=1,
        downtime_seconds=12.5,
    )


def test_uptime_read_json_has_exactly_the_architecture_fields():
    raw = json.loads(_uptime(LatencyPercentiles(p50=10, p95=20, p99=30)).model_dump_json())

    assert set(raw) == {
        "monitor_id",
        "window",
        "start",
        "end",
        "total_probes",
        "successful_probes",
        "uptime_pct",
        "latency_ms",
        "incident_count",
        "downtime_seconds",
    }
    assert raw["window"] == "24h"
    assert raw["latency_ms"] == {"p50": 10, "p95": 20, "p99": 30}


def test_uptime_read_serializes_missing_latency_as_null():
    assert json.loads(_uptime(None).model_dump_json())["latency_ms"] is None


def test_monitor_detail_still_reads_as_a_monitor():
    monitor = MonitorRead(
        id=uuid.uuid4(),
        name="payments-api",
        url="https://payments-api.example.test/health",
        method=HttpMethod.GET,
        expected_status_codes=[200],
        keyword=None,
        interval_seconds=60,
        timeout_seconds=10.0,
        follow_redirects=True,
        verify_tls=True,
        failure_threshold=3,
        recovery_threshold=2,
        reopen_cooldown_seconds=300,
        enabled=True,
        status=MonitorStatus.UNKNOWN,
        consecutive_failures=0,
        consecutive_successes=0,
        last_probe_at=None,
        last_status_change_at=None,
        tls_expires_at=NOW + timedelta(days=64),
        tls_alert_level=TlsAlertLevel.NONE,
        created_at=NOW,
        updated_at=NOW,
    )
    detail = MonitorDetail(**monitor.model_dump(), latest_probe_runs=[], uptime=_uptime(None))

    # Consumers of the pre-#9 `monitor show --json` output keep working: the fields are additive.
    assert MonitorRead.model_validate_json(detail.model_dump_json()) == monitor
