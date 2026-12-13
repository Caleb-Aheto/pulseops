"""Tests for the exception hierarchy in ``pulseops.core.errors`` (ARCHITECTURE §9.1)."""

import inspect
from collections.abc import Callable
from uuid import uuid4

import pytest

from pulseops.core import errors
from pulseops.core.errors import (
    AuditRejectedError,
    AuthenticationError,
    ConfigurationError,
    ConflictError,
    DatabaseUnavailableError,
    DomainValidationError,
    NotFoundError,
    PayloadTooLargeError,
    PulseOpsError,
    RateLimitedError,
)

# One row per line of the §9.1 table: (factory, code, HTTP status, CLI exit code).
# §9.1 gives no CLI exit code for AuthenticationError ("n/a"); it keeps the base's generic 1.
SECTION_9_1: list[tuple[Callable[[], PulseOpsError], str, int, int]] = [
    (PulseOpsError, "internal_error", 500, 1),
    (ConfigurationError, "configuration_error", 500, 78),
    (AuthenticationError, "unauthorized", 401, 1),
    (lambda: NotFoundError("monitor"), "monitor_not_found", 404, 3),
    (lambda: NotFoundError("incident"), "incident_not_found", 404, 3),
    (lambda: NotFoundError("report"), "report_not_found", 404, 3),
    (lambda: ConflictError("monitor_name_taken"), "monitor_name_taken", 409, 4),
    (lambda: ConflictError("incident_resolved"), "incident_resolved", 409, 4),
    (DomainValidationError, "validation_error", 422, 5),
    (lambda: RateLimitedError(retry_after=12), "manual_probe_cooldown", 429, 6),
    (PayloadTooLargeError, "payload_too_large", 413, 5),
    (lambda: AuditRejectedError(uuid4()), "audit_rejected", 422, 7),
    (DatabaseUnavailableError, "database_unavailable", 503, 8),
]


@pytest.mark.parametrize(
    ("factory", "code", "http_status", "exit_code"),
    SECTION_9_1,
    ids=[row[1] for row in SECTION_9_1],
)
def test_error_matches_section_9_1_row(
    factory: Callable[[], PulseOpsError], code: str, http_status: int, exit_code: int
):
    error = factory()

    assert isinstance(error, PulseOpsError)
    assert error.code == code
    assert error.http_status == http_status
    assert error.exit_code == exit_code
    assert type(error).http_status == http_status
    assert type(error).exit_code == exit_code


@pytest.mark.parametrize(
    ("cls", "code"),
    [
        (PulseOpsError, "internal_error"),
        (ConfigurationError, "configuration_error"),
        (AuthenticationError, "unauthorized"),
        (DomainValidationError, "validation_error"),
        (RateLimitedError, "manual_probe_cooldown"),
        (PayloadTooLargeError, "payload_too_large"),
        (AuditRejectedError, "audit_rejected"),
        (DatabaseUnavailableError, "database_unavailable"),
    ],
)
def test_default_code_is_a_class_attribute(cls: type[PulseOpsError], code: str):
    assert cls.code == code


def test_every_public_error_class_is_covered_by_the_table():
    public = {
        obj
        for _, obj in inspect.getmembers(errors, inspect.isclass)
        if issubclass(obj, PulseOpsError)
    }
    covered = {type(factory()) for factory, *_ in SECTION_9_1}

    assert public == covered


def test_detail_is_the_message_and_defaults_per_class():
    assert str(DatabaseUnavailableError()) == "The database is unavailable."
    error = DomainValidationError("timeout must be below interval")

    assert error.detail == "timeout must be below interval"
    assert str(error) == "timeout must be below interval"
    assert error.code == "validation_error"


def test_code_can_be_overridden_per_instance_without_touching_the_class():
    error = PulseOpsError("boom", code="custom_code")

    assert error.code == "custom_code"
    assert PulseOpsError.code == "internal_error"


def test_not_found_builds_entity_code_and_detail():
    error = NotFoundError("monitor")

    assert error.entity == "monitor"
    assert error.code == "monitor_not_found"
    assert error.detail == "Monitor not found."
    assert NotFoundError("monitor", "Monitor 'api' not found.").detail == "Monitor 'api' not found."
    assert NotFoundError.code == "not_found"


def test_conflict_requires_its_specific_code():
    error = ConflictError("monitor_name_taken", "A monitor named 'api' already exists.")

    assert error.code == "monitor_name_taken"
    assert error.detail == "A monitor named 'api' already exists."
    assert ConflictError.code == "conflict"


def test_rate_limited_carries_retry_after_seconds():
    error = RateLimitedError(retry_after=17)

    assert error.retry_after == 17
    assert isinstance(error.retry_after, int)
    assert error.detail == "Retry after 17 seconds."
    assert RateLimitedError(5, "Cooling down.").detail == "Cooling down."


def test_audit_rejected_carries_report_id():
    report_id = uuid4()

    error = AuditRejectedError(report_id)

    assert error.report_id == report_id
    assert error.detail == AuditRejectedError.default_detail


def test_errors_can_be_raised_and_caught_through_the_base_class():
    with pytest.raises(PulseOpsError) as caught:
        raise NotFoundError("incident")

    assert caught.value.exit_code == 3
