"""Tests for ``pulseops.core.logging`` (ARCHITECTURE §14)."""

import io
import json
import logging
import re
import sys
from datetime import UTC, datetime
from enum import Enum
from uuid import UUID

import pytest
from pydantic import SecretStr

from pulseops.core.config import Settings
from pulseops.core.logging import REDACTED, JsonFormatter, configure_logging, log_event

TOKEN = "tok-Zq8vR3nX5mK1pW7c"
DB_PASSWORD = "pg-Hx4tY9bQ2"
_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


class _Priority(Enum):
    HIGH = 1


def _settings(**values: object) -> Settings:
    return Settings(_env_file=None, **values)


@pytest.fixture
def json_stream() -> io.StringIO:
    """Root logging configured for JSON output into a buffer, with a token and DB password."""
    stream = io.StringIO()
    settings = _settings(
        env="prod",
        api_token=TOKEN,
        database_url=f"postgresql://pulseops:{DB_PASSWORD}@db/pulseops",
    )
    configure_logging(settings, stream=stream)
    return stream


def _lines(stream: io.StringIO) -> list[str]:
    return stream.getvalue().splitlines()


def _only_record(stream: io.StringIO) -> dict[str, object]:
    lines = _lines(stream)
    assert len(lines) == 1, lines
    record = json.loads(lines[0])
    assert isinstance(record, dict)
    return record


def test_json_formatter_emits_one_line_with_standard_keys_and_fields(json_stream: io.StringIO):
    logger = logging.getLogger("pulseops.tests.json")

    log_event(logger, "probe.completed", monitor_id="m-1", outcome="success", duration_ms=12.5)

    record = _only_record(json_stream)
    assert record == {
        "ts": record["ts"],
        "level": "INFO",
        "logger": "pulseops.tests.json",
        "event": "probe.completed",
        "monitor_id": "m-1",
        "outcome": "success",
        "duration_ms": 12.5,
    }
    assert isinstance(record["ts"], str)
    assert _TS.match(record["ts"]), record["ts"]
    parsed = datetime.fromisoformat(record["ts"])
    assert parsed.utcoffset() is not None
    assert parsed.utcoffset().total_seconds() == 0  # type: ignore[union-attr]  # checked above
    assert abs((datetime.now(UTC) - parsed).total_seconds()) < 60


def test_api_token_never_appears_in_json_output(json_stream: io.StringIO):
    logger = logging.getLogger("pulseops.tests.secrets")
    settings_token = SecretStr(TOKEN)

    log_event(logger, "api.request", api_token=TOKEN)
    log_event(logger, "api.request", token=settings_token)
    log_event(logger, "api.request", header=f"Bearer {TOKEN}")
    log_event(logger, "api.request", authorization=f"Bearer {TOKEN}", password=DB_PASSWORD)
    logger.warning("token was %s", TOKEN, extra={"event": "legacy", "api_token": TOKEN})
    log_event(logger, "db.connected", url=f"postgresql+asyncpg://pulseops:{DB_PASSWORD}@db/x")

    output = json_stream.getvalue()
    assert TOKEN not in output
    assert DB_PASSWORD not in output
    records = [json.loads(line) for line in _lines(json_stream)]
    assert records[0]["api_token"] == REDACTED
    assert records[1]["token"] == REDACTED
    assert records[2]["header"] == f"Bearer {REDACTED}"
    assert records[3]["authorization"] == REDACTED
    assert records[3]["password"] == REDACTED
    assert records[4]["event"] == "legacy"
    assert records[4]["api_token"] == REDACTED
    assert records[5]["url"] == f"postgresql+asyncpg://pulseops:{REDACTED}@db/x"


def test_secret_values_are_redacted_whatever_the_field_name(json_stream: io.StringIO):
    log_event(logging.getLogger("pulseops.tests"), "x", harmless=SecretStr("abc-secret-value"))

    assert _only_record(json_stream)["harmless"] == REDACTED


def test_field_names_may_shadow_log_record_attributes(json_stream: io.StringIO):
    log_event(logging.getLogger("pulseops.tests"), "monitor.created", name="payments-api")

    assert _only_record(json_stream)["name"] == "payments-api"


def test_standard_keys_win_over_fields_with_the_same_name(json_stream: io.StringIO):
    log_event(logging.getLogger("pulseops.tests"), "real.event", ts="spoofed", logger="spoofed")

    record = _only_record(json_stream)
    assert record["event"] == "real.event"
    assert record["ts"] != "spoofed"
    assert record["logger"] == "pulseops.tests"


def test_plain_stdlib_records_use_the_message_as_event(json_stream: io.StringIO):
    logging.getLogger("thirdparty").warning("disk %s", "full")

    record = _only_record(json_stream)
    assert record["event"] == "disk full"
    assert record["level"] == "WARNING"
    assert record["logger"] == "thirdparty"


def test_exceptions_stay_on_one_line(json_stream: io.StringIO):
    logger = logging.getLogger("pulseops.tests")
    try:
        raise RuntimeError("kaboom")
    except RuntimeError:
        log_event(logger, "worker.job_error", level=logging.ERROR, exc_info=True, monitor_id="m")

    record = _only_record(json_stream)
    assert record["level"] == "ERROR"
    assert isinstance(record["exc_info"], str)
    assert "RuntimeError: kaboom" in record["exc_info"]
    assert "Traceback" in record["exc_info"]


def test_non_json_values_are_serialised(json_stream: io.StringIO):
    log_event(
        logging.getLogger("pulseops.tests"),
        "types",
        at=datetime(2026, 1, 1, 12, 30, tzinfo=UTC),
        day=datetime(2026, 1, 2, tzinfo=UTC).date(),
        priority=_Priority.HIGH,
        monitor_id=UUID("12345678-1234-5678-1234-567812345678"),
        other=object,
    )

    record = _only_record(json_stream)
    assert record["at"] == "2026-01-01T12:30:00Z"
    assert record["day"] == "2026-01-02"
    assert record["priority"] == 1
    assert record["monitor_id"] == "12345678-1234-5678-1234-567812345678"
    assert record["other"] == "<class 'object'>"


def test_level_comes_from_settings_and_can_be_overridden():
    stream = io.StringIO()
    configure_logging(_settings(env="prod", log_level="WARNING"), stream=stream)
    logger = logging.getLogger("pulseops.tests.level")

    log_event(logger, "hidden")
    log_event(logger, "shown", level=logging.WARNING)
    assert [json.loads(line)["event"] for line in _lines(stream)] == ["shown"]

    configure_logging(
        _settings(env="prod", log_level="WARNING"), level=logging.DEBUG, stream=stream
    )
    log_event(logger, "now.visible", level=logging.DEBUG)
    assert json.loads(_lines(stream)[-1])["event"] == "now.visible"


def test_configure_logging_replaces_its_own_handler_only():
    root = logging.getLogger()
    foreign = logging.NullHandler()
    root.addHandler(foreign)
    try:
        configure_logging(_settings(log_json=True), stream=io.StringIO())
        configure_logging(_settings(log_json=True), stream=io.StringIO())

        ours = [h for h in root.handlers if h.get_name() == "pulseops"]
        assert len(ours) == 1
        assert foreign in root.handlers
    finally:
        root.removeHandler(foreign)


def test_dev_mode_renders_event_and_fields_through_rich():
    stream = io.StringIO()
    configure_logging(_settings(env="dev", api_token=TOKEN), stream=stream)

    log_event(
        logging.getLogger("pulseops.tests.dev"),
        "monitor.created",
        monitor_id="m-42",
        api_token=TOKEN,
        note=f"leaked {TOKEN}",
    )

    output = _ANSI.sub("", stream.getvalue())  # CI sets FORCE_COLOR
    assert "monitor.created" in output
    assert "monitor_id=m-42" in output
    assert f"api_token={REDACTED}" in output
    assert TOKEN not in output


def test_dev_mode_without_rich_tracebacks_still_scrubs_exception_text():
    stream = io.StringIO()
    configure_logging(_settings(env="dev", api_token=TOKEN), stream=stream)
    handler = next(h for h in logging.getLogger().handlers if h.get_name() == "pulseops")
    assert handler.formatter is not None

    try:
        raise ValueError(TOKEN)
    except ValueError:
        record = logging.LogRecord("x", logging.ERROR, __file__, 1, "boom", None, sys.exc_info())

    rendered = handler.formatter.format(record)
    assert "boom" in rendered
    assert "ValueError" in rendered
    assert TOKEN not in rendered


def test_default_json_stream_follows_the_current_stderr(capsys: pytest.CaptureFixture[str]):
    configure_logging(_settings(env="prod"))

    log_event(logging.getLogger("pulseops.tests.stderr"), "to.stderr")
    logging.getLogger().handlers[-1].flush()

    captured = capsys.readouterr()
    assert captured.out == ""
    assert json.loads(captured.err.strip())["event"] == "to.stderr"


def test_default_dev_stream_is_stderr(capsys: pytest.CaptureFixture[str]):
    configure_logging(_settings(env="dev"))

    log_event(logging.getLogger("pulseops.tests.stderr"), "dev.to.stderr")

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "dev.to.stderr" in captured.err


def test_empty_secrets_are_ignored_by_the_scrubber():
    formatter = JsonFormatter(secrets=["", TOKEN])
    record = logging.LogRecord("x", logging.INFO, __file__, 1, f"plain {TOKEN}", None, None)

    rendered = json.loads(formatter.format(record))

    assert rendered["event"] == f"plain {REDACTED}"


def test_the_alert_webhook_url_is_scrubbed_from_every_line():
    webhook = "https://hooks.example.test/services/T0/B0/webhook-secret-path"
    stream = io.StringIO()
    configure_logging(_settings(env="prod", alert_webhook_url=webhook), stream=stream)

    log_event(logging.getLogger("pulseops.tests"), "oops", target=webhook)

    output = stream.getvalue()
    assert "webhook-secret-path" not in output
    assert _only_record(stream)["target"] == REDACTED
