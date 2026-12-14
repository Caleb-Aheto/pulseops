"""Exception handlers that render RFC 9457 ``application/problem+json`` (ARCHITECTURE §9.2).

* ``PulseOpsError`` (and every subclass) → its ``http_status`` and ``code``.
* ``RequestValidationError`` → 422 ``validation_error`` with ``errors`` (inputs are never echoed).
* Any other exception → a generic 500 ``internal_error``; the traceback is logged, never returned.
"""

import logging
from collections.abc import Mapping, Sequence
from http import HTTPStatus
from typing import Final

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from pulseops.api.middleware import REQUEST_ID_HEADER, new_request_id, request_id_of
from pulseops.core.errors import (
    AuditRejectedError,
    AuthenticationError,
    PulseOpsError,
    RateLimitedError,
)
from pulseops.core.logging import log_event
from pulseops.schemas.common import ProblemDetail, ValidationIssue

logger = logging.getLogger(__name__)

PROBLEM_MEDIA_TYPE: Final = "application/problem+json"
PROBLEM_TYPE_BASE: Final = "https://pulseops.dev/problems/"
VALIDATION_ERROR: Final = "validation_error"
INTERNAL_ERROR: Final = "internal_error"
INTERNAL_ERROR_DETAIL: Final = "An internal error occurred."
# 422 by number: its HTTPStatus member name differs between Python 3.12 and 3.13.
UNPROCESSABLE: Final = 422


def problem_response(
    request: Request,
    *,
    status: int,
    code: str,
    detail: str,
    errors: Sequence[ValidationIssue] | None = None,
    headers: Mapping[str, str] | None = None,
    extra: Mapping[str, object] | None = None,
    request_id: str | None = None,
) -> JSONResponse:
    """Build the problem+json response for ``request`` (§9.2 envelope).

    ``request_id`` defaults to the id the middleware assigned to the request.
    """
    problem = ProblemDetail(
        type=f"{PROBLEM_TYPE_BASE}{code}",
        title=HTTPStatus(status).phrase,
        status=status,
        detail=detail,
        instance=request.url.path,
        code=code,
        request_id=request_id if request_id is not None else request_id_of(request),
        errors=list(errors) if errors is not None else None,
    )
    content = problem.model_dump(mode="json", exclude_none=True)
    content["request_id"] = problem.request_id  # always present, even when unknown
    content.update(extra or {})
    return JSONResponse(
        content, status_code=status, headers=dict(headers or {}), media_type=PROBLEM_MEDIA_TYPE
    )


async def pulseops_error_handler(request: Request, exc: PulseOpsError) -> JSONResponse:
    """Map a ``PulseOpsError`` to its status and ``code``, with the §9.2 extra headers/fields."""
    headers: dict[str, str] = {}
    extra: dict[str, object] = {}
    if isinstance(exc, AuthenticationError):
        headers["WWW-Authenticate"] = "Bearer"
    if isinstance(exc, RateLimitedError):
        headers["Retry-After"] = str(exc.retry_after)
    if isinstance(exc, AuditRejectedError):
        extra["report_id"] = str(exc.report_id)
    return problem_response(
        request,
        status=exc.http_status,
        code=exc.code,
        detail=exc.detail,
        headers=headers,
        extra=extra,
    )


async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """Render a request-validation failure as 422 ``validation_error`` with ``errors``."""
    issues = [
        ValidationIssue(loc=list(error["loc"]), msg=error["msg"], type=error["type"])
        for error in exc.errors()
    ]
    return problem_response(
        request,
        status=UNPROCESSABLE,
        code=VALIDATION_ERROR,
        detail="The request is invalid.",
        errors=issues,
    )


async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
    """Log an unexpected exception with its traceback and return a generic 500.

    This handler runs outside the request-id middleware (Starlette calls it from its outermost
    error layer), so it sets ``X-Request-ID`` itself.
    """
    request_id = request_id_of(request) or new_request_id()
    log_event(
        logger,
        "api.internal_error",
        level=logging.ERROR,
        exc_info=True,
        error_class=type(exc).__name__,
        method=request.method,
        path=request.url.path,
        request_id=request_id,
    )
    return problem_response(
        request,
        status=HTTPStatus.INTERNAL_SERVER_ERROR,
        code=INTERNAL_ERROR,
        detail=INTERNAL_ERROR_DETAIL,
        headers={REQUEST_ID_HEADER: request_id},
        request_id=request_id,
    )


def register_error_handlers(app: FastAPI) -> None:
    """Install every §9.2 handler on ``app``."""
    app.add_exception_handler(PulseOpsError, pulseops_error_handler)
    app.add_exception_handler(RequestValidationError, validation_error_handler)
    app.add_exception_handler(Exception, unhandled_error_handler)
