"""ProbeSpec and ProbeResult value objects."""

import dataclasses
from datetime import UTC, datetime

import pytest

from pulseops.domain.enums import HttpMethod, ProbeOutcome
from pulseops.probes.result import ProbeResult, ProbeSpec


def test_probe_spec_defaults_mirror_monitor_defaults():
    spec = ProbeSpec(url="https://service.test/health")

    assert spec.method is HttpMethod.GET
    assert spec.expected_status_codes == frozenset({200})
    assert spec.keyword is None
    assert spec.timeout_seconds == 10.0
    assert spec.interval_seconds == 60
    assert spec.follow_redirects is True
    assert spec.verify_tls is True


def test_probe_spec_is_frozen_and_slotted():
    spec = ProbeSpec(url="https://service.test/health")

    with pytest.raises(dataclasses.FrozenInstanceError):
        spec.url = "https://other.test/"  # type: ignore[misc] - asserting immutability
    assert not hasattr(spec, "__dict__")


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"expected_status_codes": frozenset()}, "expected_status_codes must not be empty"),
        ({"timeout_seconds": 0}, "timeout_seconds must be positive"),
        ({"method": HttpMethod.HEAD, "keyword": "ok"}, "keyword requires method GET"),
    ],
)
def test_probe_spec_rejects_an_unrunnable_configuration(overrides: dict[str, object], message: str):
    with pytest.raises(ValueError, match=message):
        ProbeSpec(url="https://service.test/health", **overrides)  # type: ignore[arg-type] - parametrized overrides


def test_probe_result_is_frozen_and_slotted():
    now = datetime(2026, 1, 1, tzinfo=UTC)
    result = ProbeResult(
        outcome=ProbeOutcome.SUCCESS,
        status_code=200,
        error_type=None,
        error_message=None,
        duration_ms=12,
        response_bytes=None,
        attempts=1,
        started_at=now,
        finished_at=now,
    )

    with pytest.raises(dataclasses.FrozenInstanceError):
        result.attempts = 2  # type: ignore[misc] - asserting immutability
    assert not hasattr(result, "__dict__")
