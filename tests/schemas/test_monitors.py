"""Tests for the monitor schemas: every ARCHITECTURE §10.1 constraint, valid and invalid."""

import uuid
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from pulseops.domain.enums import HttpMethod, MonitorStatus, TlsAlertLevel
from pulseops.schemas.monitors import (
    MAX_URL_LENGTH,
    MonitorCreate,
    MonitorRead,
    MonitorUpdate,
    cross_field_errors,
)

VALID: dict[str, object] = {"name": "payments-api", "url": "https://payments.example.test/health"}


def _create(**overrides: object) -> MonitorCreate:
    return MonitorCreate.model_validate(VALID | overrides)


def _error_fields(exc: pytest.ExceptionInfo[ValidationError]) -> set[str]:
    return {".".join(str(part) for part in error["loc"]) for error in exc.value.errors()}


# --- MonitorCreate: defaults ------------------------------------------------------------


def test_create_applies_the_documented_defaults():
    monitor = _create()

    assert monitor.method is HttpMethod.GET
    assert monitor.expected_status_codes == [200]
    assert monitor.keyword is None
    assert monitor.interval_seconds == 60
    assert monitor.timeout_seconds == 10.0
    assert monitor.follow_redirects is True
    assert monitor.verify_tls is True
    assert monitor.failure_threshold == 3
    assert monitor.recovery_threshold == 2
    assert monitor.reopen_cooldown_seconds == 300
    assert monitor.enabled is True


def test_create_forbids_unknown_fields():
    with pytest.raises(ValidationError) as exc:
        _create(status="up")

    assert _error_fields(exc) == {"status"}


# --- name ----------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["a", "0", "payments-api", "a1-b2-c3", "a" * 64])
def test_create_accepts_a_valid_slug(name: str):
    assert _create(name=name).name == name


@pytest.mark.parametrize(
    "name",
    ["", "Payments", "-api", "api-", "api_v2", "api.v2", "api v2", "ápi", "a" * 65],
)
def test_create_rejects_a_bad_slug(name: str):
    with pytest.raises(ValidationError) as exc:
        _create(name=name)

    assert _error_fields(exc) == {"name"}


# --- url -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://svc.example.test",
        "https://svc.example.test:8443/health?full=1",
        "HTTPS://svc.example.test/",
        "http://[2001:db8::1]/health",
    ],
)
def test_create_accepts_an_http_url(url: str):
    assert _create(url=url).url == url


@pytest.mark.parametrize(
    "url",
    [
        "ftp://files.example.test/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "svc.example.test/health",
        "//svc.example.test/health",
    ],
)
def test_create_rejects_a_non_http_scheme(url: str):
    with pytest.raises(ValidationError, match="url scheme must be http or https") as exc:
        _create(url=url)

    assert _error_fields(exc) == {"url"}


@pytest.mark.parametrize(
    "url",
    [
        "https://user:s3cret@svc.example.test/",
        "https://user@svc.example.test/",
        "https://:s3cret@svc.example.test/",
        "https://@svc.example.test/",
    ],
)
def test_create_rejects_a_url_with_userinfo(url: str):
    with pytest.raises(ValidationError, match="must not contain userinfo") as exc:
        _create(url=url)

    assert _error_fields(exc) == {"url"}


@pytest.mark.parametrize("url", ["https:///health", "http://:8080/"])
def test_create_rejects_a_url_without_a_host(url: str):
    with pytest.raises(ValidationError, match="url must include a host"):
        _create(url=url)


@pytest.mark.parametrize("url", ["https://svc.example.test/a b", "https://svc.example.test/\n"])
def test_create_rejects_a_url_with_whitespace(url: str):
    with pytest.raises(ValidationError, match="url must not contain whitespace"):
        _create(url=url)


def test_create_accepts_a_url_of_exactly_2048_characters():
    prefix = "https://svc.example.test/"
    url = prefix + "a" * (MAX_URL_LENGTH - len(prefix))

    assert len(_create(url=url).url) == MAX_URL_LENGTH


def test_create_rejects_a_url_longer_than_2048_characters():
    prefix = "https://svc.example.test/"
    url = prefix + "a" * (MAX_URL_LENGTH + 1 - len(prefix))

    with pytest.raises(ValidationError) as exc:
        _create(url=url)

    assert _error_fields(exc) == {"url"}
    assert exc.value.errors()[0]["type"] == "string_too_long"


# --- method and keyword ---------------------------------------------------------------


def test_create_accepts_a_keyword_with_get():
    assert _create(keyword="healthy").keyword == "healthy"


def test_create_accepts_head_without_a_keyword():
    assert _create(method="HEAD").method is HttpMethod.HEAD


def test_create_rejects_a_keyword_with_head():
    with pytest.raises(ValidationError, match="keyword requires method GET"):
        _create(method="HEAD", keyword="healthy")


@pytest.mark.parametrize("method", ["POST", "get", "PUT"])
def test_create_rejects_an_unsupported_method(method: str):
    with pytest.raises(ValidationError) as exc:
        _create(method=method)

    assert _error_fields(exc) == {"method"}


@pytest.mark.parametrize("keyword", ["", "k" * 257])
def test_create_rejects_a_keyword_of_bad_length(keyword: str):
    with pytest.raises(ValidationError) as exc:
        _create(keyword=keyword)

    assert _error_fields(exc) == {"keyword"}


def test_create_accepts_a_keyword_of_256_characters():
    assert _create(keyword="k" * 256).keyword == "k" * 256


# --- expected_status_codes ---------------------------------------------------------------


@pytest.mark.parametrize("codes", [[100], [599], [200, 204, 301], list(range(200, 220))])
def test_create_accepts_valid_status_codes(codes: list[int]):
    assert _create(expected_status_codes=codes).expected_status_codes == codes


def test_create_rejects_duplicate_status_codes():
    with pytest.raises(ValidationError, match="must not contain duplicates") as exc:
        _create(expected_status_codes=[200, 204, 200])

    assert _error_fields(exc) == {"expected_status_codes"}


@pytest.mark.parametrize("code", [99, 600, 0, -200])
def test_create_rejects_an_out_of_range_status_code(code: int):
    with pytest.raises(ValidationError) as exc:
        _create(expected_status_codes=[200, code])

    assert _error_fields(exc) == {"expected_status_codes.1"}


@pytest.mark.parametrize("codes", [[], list(range(200, 221))])
def test_create_rejects_a_status_code_list_of_bad_size(codes: list[int]):
    with pytest.raises(ValidationError) as exc:
        _create(expected_status_codes=codes)

    assert _error_fields(exc) == {"expected_status_codes"}


# --- interval and timeout -----------------------------------------------------------------


@pytest.mark.parametrize("interval", [10, 60, 86400])
def test_create_accepts_an_interval_in_range(interval: int):
    assert _create(interval_seconds=interval, timeout_seconds=5).interval_seconds == interval


@pytest.mark.parametrize("interval", [9, 0, -60, 86401])
def test_create_rejects_an_interval_out_of_range(interval: int):
    with pytest.raises(ValidationError) as exc:
        _create(interval_seconds=interval, timeout_seconds=5)

    assert _error_fields(exc) == {"interval_seconds"}


@pytest.mark.parametrize(("interval", "timeout"), [(10, 10), (10, 10.5), (30, 30.0), (30, 60)])
def test_create_rejects_a_timeout_not_below_the_interval(interval: int, timeout: float):
    with pytest.raises(ValidationError, match="timeout_seconds must be lower than interval"):
        _create(interval_seconds=interval, timeout_seconds=timeout)


@pytest.mark.parametrize("timeout", [0, -1, 60.5])
def test_create_rejects_a_timeout_out_of_range(timeout: float):
    with pytest.raises(ValidationError) as exc:
        _create(interval_seconds=120, timeout_seconds=timeout)

    assert _error_fields(exc) == {"timeout_seconds"}


@pytest.mark.parametrize("timeout", [0.1, 9.99, 60])
def test_create_accepts_a_timeout_in_range(timeout: float):
    assert _create(interval_seconds=120, timeout_seconds=timeout).timeout_seconds == timeout


# --- thresholds and cooldown -------------------------------------------------------------


@pytest.mark.parametrize("field", ["failure_threshold", "recovery_threshold"])
@pytest.mark.parametrize("value", [0, 11])
def test_create_rejects_a_threshold_out_of_range(field: str, value: int):
    with pytest.raises(ValidationError) as exc:
        _create(**{field: value})

    assert _error_fields(exc) == {field}


@pytest.mark.parametrize("value", [-1, 86401])
def test_create_rejects_a_cooldown_out_of_range(value: int):
    with pytest.raises(ValidationError) as exc:
        _create(reopen_cooldown_seconds=value)

    assert _error_fields(exc) == {"reopen_cooldown_seconds"}


@pytest.mark.parametrize(
    "values",
    [
        {"failure_threshold": 1, "recovery_threshold": 10},
        {"reopen_cooldown_seconds": 0},
        {"reopen_cooldown_seconds": 86400},
    ],
)
def test_create_accepts_boundary_thresholds_and_cooldowns(values: dict[str, int]):
    monitor = _create(**values)

    assert monitor.model_dump(include=set(values)) == values


# --- cross_field_errors -------------------------------------------------------------------


def test_cross_field_errors_reports_every_violation():
    errors = cross_field_errors(
        method=HttpMethod.HEAD, keyword="ok", interval_seconds=10, timeout_seconds=10
    )

    assert errors == [
        "timeout_seconds must be lower than interval_seconds",
        "keyword requires method GET",
    ]


def test_cross_field_errors_is_empty_for_a_valid_configuration():
    assert (
        cross_field_errors(
            method=HttpMethod.GET, keyword="ok", interval_seconds=10, timeout_seconds=9.9
        )
        == []
    )


# --- MonitorUpdate ---------------------------------------------------------------------


def test_update_with_no_fields_has_no_changes():
    assert MonitorUpdate().changes() == {}


def test_update_reports_only_the_fields_that_were_set():
    update = MonitorUpdate(interval_seconds=30, keyword=None)

    assert update.changes() == {"interval_seconds": 30, "keyword": None}


@pytest.mark.parametrize("field", ["name", "url", "interval_seconds", "enabled", "method"])
def test_update_rejects_an_explicit_null_for_a_required_column(field: str):
    with pytest.raises(ValidationError, match=f"{field} may not be null"):
        MonitorUpdate.model_validate({field: None})


@pytest.mark.parametrize(
    "values",
    [
        {"name": "Bad Name"},
        {"url": "ftp://files.example.test/"},
        {"url": "https://user:pw@svc.example.test/"},
        {"interval_seconds": 9},
        {"timeout_seconds": 0},
        {"expected_status_codes": [200, 200]},
        {"keyword": ""},
        {"failure_threshold": 11},
        {"unknown": 1},
    ],
)
def test_update_applies_the_field_constraints(values: dict[str, object]):
    with pytest.raises(ValidationError):
        MonitorUpdate.model_validate(values)


# --- MonitorRead ----------------------------------------------------------------------


def test_read_serialises_timestamps_as_utc_z():
    moment = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
    read = MonitorRead.model_validate(
        _create().model_dump()
        | {
            "id": uuid.uuid4(),
            "status": MonitorStatus.UNKNOWN,
            "consecutive_failures": 0,
            "consecutive_successes": 0,
            "last_probe_at": None,
            "last_status_change_at": None,
            "tls_expires_at": moment,
            "tls_alert_level": TlsAlertLevel.WARNING,
            "created_at": moment,
            "updated_at": moment,
        }
    )

    assert '"created_at":"2026-01-01T12:00:00Z"' in read.model_dump_json()
    # #48: the certificate expiry uses the same UTC `Z` form, and the level its enum value.
    assert '"tls_expires_at":"2026-01-01T12:00:00Z"' in read.model_dump_json()
    assert '"tls_alert_level":"warning"' in read.model_dump_json()
