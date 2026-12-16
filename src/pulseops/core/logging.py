"""Structured logging: Rich in dev, one-line JSON in prod (ARCHITECTURE §14).

Every record carries a stable ``event`` name plus fields. Secrets never reach the output:
fields with a sensitive name or a ``SecretStr`` value are redacted, and the configured API
token and database password are scrubbed from the rendered line as a last line of defence.
"""

import json
import logging
import sys
from collections.abc import Iterable, Mapping
from datetime import UTC, date, datetime
from enum import Enum
from typing import TextIO, override

from pydantic import SecretBytes, SecretStr
from rich.console import Console
from rich.logging import RichHandler
from sqlalchemy.engine import make_url

from pulseops.core.config import Settings

REDACTED = "[REDACTED]"
_HANDLER_NAME = "pulseops"
# Record attribute that `log_event` stores its fields under, so a field may be called
# `name`, `module` or anything else that `LogRecord` itself defines.
_FIELDS_ATTR = "pulseops_fields"
_SENSITIVE_KEY_PARTS = ("token", "password", "passwd", "secret", "authorization", "cookie")
_STANDARD_ATTRS = frozenset(vars(logging.LogRecord("", logging.INFO, "", 0, "", None, None))) | {
    "message",
    "asctime",
    "taskName",
}


def log_event(
    logger: logging.Logger,
    event: str,
    /,
    *,
    level: int = logging.INFO,
    exc_info: bool = False,
    **fields: object,
) -> None:
    """Log the stable ``event`` name with structured ``fields`` (ARCHITECTURE §14)."""
    logger.log(level, event, exc_info=exc_info, extra={"event": event, _FIELDS_ATTR: fields})


def _is_sensitive(key: str) -> bool:
    lowered = key.lower()
    return any(part in lowered for part in _SENSITIVE_KEY_PARTS)


def _redact(key: str, value: object) -> object:
    if isinstance(value, SecretStr | SecretBytes) or _is_sensitive(key):
        return REDACTED
    return value


def _record_fields(record: logging.LogRecord) -> dict[str, object]:
    """Collect ``extra=`` attributes and ``log_event`` fields, redacted, in insertion order."""
    fields: dict[str, object] = {
        key: value
        for key, value in vars(record).items()
        if key not in _STANDARD_ATTRS and key not in {"event", _FIELDS_ATTR}
    }
    nested = getattr(record, _FIELDS_ATTR, None)
    if isinstance(nested, Mapping):
        fields.update({str(key): value for key, value in nested.items()})
    return {key: _redact(key, value) for key, value in fields.items()}


def _event_name(record: logging.LogRecord) -> str:
    event = getattr(record, "event", None)
    return event if isinstance(event, str) else record.getMessage()


def _json_default(value: object) -> object:
    if isinstance(value, datetime):
        return _iso_z(value)
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    return str(value)  # UUID, Path, Decimal, ...


def _iso_z(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


class _SecretScrubber:
    """Replace known secret values anywhere in a rendered line."""

    def __init__(self, secrets: Iterable[str]) -> None:
        variants: set[str] = set()
        for secret in secrets:
            if secret:
                variants.add(secret)
                variants.add(json.dumps(secret)[1:-1])  # as it appears inside a JSON string
        # Longest first, so a secret that contains another is replaced whole.
        self._secrets = sorted(variants, key=len, reverse=True)

    def __call__(self, text: str) -> str:
        for secret in self._secrets:
            text = text.replace(secret, REDACTED)
        return text


class JsonFormatter(logging.Formatter):
    """Render a record as one JSON line: ``ts``, ``level``, ``logger``, ``event``, fields."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        super().__init__()
        self._scrub = _SecretScrubber(secrets)

    @override
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = _record_fields(record)
        payload.update(
            {
                "ts": _iso_z(datetime.fromtimestamp(record.created, tz=UTC)),
                "level": record.levelname,
                "logger": record.name,
                "event": _event_name(record),
            }
        )
        if record.exc_info:
            payload["exc_info"] = self.formatException(record.exc_info)
        # json.dumps escapes newlines, so the result is always exactly one line.
        return self._scrub(json.dumps(payload, default=_json_default, ensure_ascii=False))


class KeyValueFormatter(logging.Formatter):
    """Render ``event key=value ...`` for the human-oriented dev handler."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        super().__init__("%(message)s")
        self._scrub = _SecretScrubber(secrets)

    @override
    def formatMessage(self, record: logging.LogRecord) -> str:
        parts = [_event_name(record)]
        parts.extend(
            f"{key}={_json_default(value)}" for key, value in _record_fields(record).items()
        )
        return self._scrub(" ".join(parts))

    @override
    def format(self, record: logging.LogRecord) -> str:
        return self._scrub(super().format(record))


class _StderrHandler(logging.StreamHandler[TextIO]):
    """Write to whatever ``sys.stderr`` is at emit time (survives test redirection)."""

    def __init__(self) -> None:
        super().__init__(sys.stderr)

    @override
    def emit(self, record: logging.LogRecord) -> None:
        # `Handler.handle` holds the handler lock around `emit`.
        self.stream = sys.stderr
        super().emit(record)

    @override
    def flush(self) -> None:
        self.stream = sys.stderr
        super().flush()


def _secrets(settings: Settings) -> list[str]:
    secrets: list[str] = []
    if settings.api_token is not None:
        secrets.append(settings.api_token.get_secret_value())
    password = make_url(settings.database_url).password
    if password:
        secrets.append(str(password))
    webhook = settings.alert_webhook_url.get_secret_value()
    if webhook:
        secrets.append(webhook)
    return secrets


def configure_logging(
    settings: Settings,
    *,
    level: int | str | None = None,
    stream: TextIO | None = None,
) -> None:
    """Install the PulseOps handler on the root logger, replacing any earlier one.

    ``level`` overrides ``settings.log_level`` (the CLI's ``--verbose`` passes ``DEBUG``).
    ``stream`` defaults to the current ``sys.stderr``.
    """
    secrets = _secrets(settings)
    handler: logging.Handler
    if settings.log_json:
        handler = logging.StreamHandler(stream) if stream is not None else _StderrHandler()
        handler.setFormatter(JsonFormatter(secrets))
    else:
        console = Console(file=stream) if stream is not None else Console(stderr=True)
        handler = RichHandler(console=console, rich_tracebacks=True, show_path=False)
        handler.setFormatter(KeyValueFormatter(secrets))
    handler.set_name(_HANDLER_NAME)

    root = logging.getLogger()
    for existing in [h for h in root.handlers if h.get_name() == _HANDLER_NAME]:
        root.removeHandler(existing)
        existing.close()
    root.addHandler(handler)
    root.setLevel(level if level is not None else settings.log_level)
