"""The streamed, size-capped multipart audit upload (ARCHITECTURE §10 row 16, §12.1, §15).

The upload route declares no ``Form``/``File`` parameters, so FastAPI never buffers the body
before this dependency runs. Here:

1. A ``Content-Length`` above the cap gives 413 before a single body byte is read.
2. Otherwise ``receive`` is wrapped with a byte counter, and Starlette's streaming multipart
   parser writes the file part chunk by chunk into a ``SpooledTemporaryFile`` (in memory up to
   1 MiB, then on disk). The counter raises ``PayloadTooLargeError`` as soon as the body passes
   the cap plus a small allowance for the multipart framing, so an oversized upload is cut off
   mid-stream and never held in memory.
3. The file part's exact size is then checked against the cap, and the other fields are
   validated with ``AuditUploadForm`` (422 ``validation_error`` on failure).
"""

import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, MutableMapping
from dataclasses import dataclass
from typing import Annotated, Any, BinaryIO, Final

from fastapi import Depends, Request
from fastapi.datastructures import FormData
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError

from pulseops.api.deps import SettingsDep
from pulseops.core.errors import PayloadTooLargeError
from pulseops.domain.enums import LogFormat
from pulseops.schemas.audits import AuditUploadForm

# Room for the multipart boundaries, part headers and the small non-file fields.
MULTIPART_OVERHEAD_BYTES: Final = 64 * 1024
FILE_FIELD: Final = "file"

# The ASGI ``receive`` callable: raw ASGI messages are untyped mappings.
type Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]

# Documents the multipart body that ``read_audit_upload`` parses by hand.
UPLOAD_OPENAPI: Final[dict[str, Any]] = {
    "requestBody": {
        "required": True,
        "content": {
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "required": [FILE_FIELD, "log_format"],
                    "properties": {
                        FILE_FIELD: {
                            "type": "string",
                            "format": "binary",
                            "description": "The log file (capped by AUDIT_MAX_UPLOAD_BYTES).",
                        },
                        "log_format": {"type": "string", "enum": [f.value for f in LogFormat]},
                        "monitor_id": {"type": "string", "format": "uuid"},
                    },
                }
            }
        },
    }
}


@dataclass(frozen=True, slots=True)
class AuditUpload:
    """A validated upload: the spooled file, its client-side name and the form fields."""

    file: BinaryIO
    filename: str
    log_format: LogFormat
    monitor_id: uuid.UUID | None


def too_large(max_bytes: int) -> PayloadTooLargeError:
    """The 413 error for an upload over ``max_bytes``."""
    return PayloadTooLargeError(f"The upload is larger than the {max_bytes}-byte limit.")


class ByteLimitedReceive:
    """Wrap ASGI ``receive``; raise ``PayloadTooLargeError`` once the body passes ``limit``."""

    def __init__(self, receive: Receive, *, limit: int, max_bytes: int) -> None:
        self._receive = receive
        self._limit = limit
        self._max_bytes = max_bytes
        self.received = 0

    async def __call__(self) -> MutableMapping[str, Any]:
        """Pass the next message through, counting its body bytes."""
        message = await self._receive()
        if message["type"] == "http.request":
            self.received += len(message.get("body", b""))
            if self.received > self._limit:
                raise too_large(self._max_bytes)
        return message


def _declared_length(request: Request) -> int | None:
    value = request.headers.get("content-length", "")
    return int(value) if value.isdigit() else None


def _validation_error(loc: str, msg: str, type_: str) -> dict[str, Any]:
    return {"type": type_, "loc": ("body", loc), "msg": msg}


def _validate(form: FormData, max_bytes: int) -> AuditUpload:
    """Check the file part and its size, then the other fields (422 or 413)."""
    errors: list[dict[str, Any]] = []
    files = form.getlist(FILE_FIELD)
    upload = files[-1] if files else None
    if upload is None:
        errors.append(_validation_error(FILE_FIELD, "Field required", "missing"))
    elif isinstance(upload, str):
        errors.append(_validation_error(FILE_FIELD, "Expected a file upload", "file_expected"))
    fields = {key: value for key, value in form.items() if key != FILE_FIELD}
    data: AuditUploadForm | None = None
    try:
        data = AuditUploadForm.model_validate(fields)
    except ValidationError as exc:
        errors.extend(
            {"type": e["type"], "loc": ("body", *e["loc"]), "msg": e["msg"]} for e in exc.errors()
        )
    # A form value is either text or an uploaded file.
    if errors or data is None or upload is None or isinstance(upload, str):
        raise RequestValidationError(errors)
    if (upload.size or 0) > max_bytes:
        raise too_large(max_bytes)
    return AuditUpload(
        file=upload.file,
        filename=upload.filename or "",
        log_format=data.log_format,
        monitor_id=data.monitor_id,
    )


async def read_audit_upload(request: Request, settings: SettingsDep) -> AsyncIterator[AuditUpload]:
    """Stream and validate the multipart upload; close its spooled file after the response."""
    max_bytes = settings.audit_max_upload_bytes
    limit = max_bytes + MULTIPART_OVERHEAD_BYTES
    declared = _declared_length(request)
    if declared is not None and declared > limit:
        raise too_large(max_bytes)
    limited = Request(
        request.scope, ByteLimitedReceive(request.receive, limit=limit, max_bytes=max_bytes)
    )
    form = await limited.form()
    try:
        yield _validate(form, max_bytes)
    finally:
        await form.close()


type AuditUploadDep = Annotated[AuditUpload, Depends(read_audit_upload)]
