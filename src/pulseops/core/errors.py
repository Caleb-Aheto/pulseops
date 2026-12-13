"""Domain exception hierarchy (ARCHITECTURE §9.1).

Every error carries a stable machine ``code``, an HTTP status, a CLI exit code and a human
``detail``. Services raise only these; the API and CLI translate them at their edges (§9.3).
"""

from typing import ClassVar
from uuid import UUID


class PulseOpsError(Exception):
    """Base class for every PulseOps error. Never raised directly."""

    # Not a ClassVar: an instance may override it (e.g. ``monitor_not_found``).
    code: str = "internal_error"
    http_status: ClassVar[int] = 500
    exit_code: ClassVar[int] = 1
    default_detail: ClassVar[str] = "An internal error occurred."

    def __init__(self, detail: str | None = None, *, code: str | None = None) -> None:
        self.detail: str = detail if detail is not None else self.default_detail
        if code is not None:
            self.code = code
        super().__init__(self.detail)


class ConfigurationError(PulseOpsError):
    """Invalid settings or an unsupported database URL at startup."""

    code = "configuration_error"
    http_status = 500
    exit_code = 78
    default_detail = "Invalid configuration."


class AuthenticationError(PulseOpsError):
    """Missing or invalid bearer token (API only; the CLI never raises it)."""

    code = "unauthorized"
    http_status = 401
    # §9.1 lists the CLI exit code as n/a: keep the generic failure code of the base class.
    exit_code = 1
    default_detail = "Missing or invalid bearer token."


class NotFoundError(PulseOpsError):
    """A monitor, incident or report does not exist; ``code`` is ``<entity>_not_found``."""

    code = "not_found"
    http_status = 404
    exit_code = 3
    default_detail = "Resource not found."

    def __init__(self, entity: str, detail: str | None = None) -> None:
        self.entity: str = entity
        super().__init__(
            detail if detail is not None else f"{entity.capitalize()} not found.",
            code=f"{entity}_not_found",
        )


class ConflictError(PulseOpsError):
    """A uniqueness or state conflict, e.g. ``monitor_name_taken`` or ``incident_resolved``."""

    code = "conflict"
    http_status = 409
    exit_code = 4
    default_detail = "The request conflicts with the current state."

    def __init__(self, code: str, detail: str | None = None) -> None:
        super().__init__(detail, code=code)


class DomainValidationError(PulseOpsError):
    """A business-rule violation that Pydantic cannot express."""

    code = "validation_error"
    http_status = 422
    exit_code = 5
    default_detail = "The request violates a business rule."


class RateLimitedError(PulseOpsError):
    """The manual probe cooldown is active; retry after ``retry_after`` seconds."""

    code = "manual_probe_cooldown"
    http_status = 429
    exit_code = 6
    default_detail = "Too many requests."

    def __init__(self, retry_after: int, detail: str | None = None) -> None:
        self.retry_after: int = retry_after
        super().__init__(
            detail if detail is not None else f"Retry after {retry_after} seconds.",
        )


class PayloadTooLargeError(PulseOpsError):
    """An audit upload exceeds ``AUDIT_MAX_UPLOAD_BYTES``."""

    code = "payload_too_large"
    http_status = 413
    exit_code = 5
    default_detail = "The upload is too large."


class AuditRejectedError(PulseOpsError):
    """The audit reject ratio was exceeded; the report is persisted as ``failed``."""

    code = "audit_rejected"
    http_status = 422
    exit_code = 7
    default_detail = "Too many log lines failed to parse; the audit was rejected."

    def __init__(self, report_id: UUID, detail: str | None = None) -> None:
        self.report_id: UUID = report_id
        super().__init__(detail)


class DatabaseUnavailableError(PulseOpsError):
    """The database driver raised ``OperationalError`` or ``InterfaceError``."""

    code = "database_unavailable"
    http_status = 503
    exit_code = 8
    default_detail = "The database is unavailable."
