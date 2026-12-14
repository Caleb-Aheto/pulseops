"""``X-Request-ID`` propagation (ARCHITECTURE §9.2).

Every HTTP response carries ``X-Request-ID``: the caller's value when it is a safe token,
otherwise a new one. The id is stored on the request state so error handlers can put it in
the problem body.
"""

import re
import uuid
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any, Final

from fastapi import Request

# The ASGI interface (Starlette's own aliases are not re-exported by FastAPI).
type Scope = MutableMapping[str, Any]
type Message = MutableMapping[str, Any]
type Receive = Callable[[], Awaitable[Message]]
type Send = Callable[[Message], Awaitable[None]]
type ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

REQUEST_ID_HEADER: Final = "X-Request-ID"
_REQUEST_ID_HEADER_RAW: Final = REQUEST_ID_HEADER.lower().encode("latin-1")
# The attribute of ``request.state`` that holds the id.
REQUEST_ID_STATE: Final = "request_id"
# Echo only short, printable tokens: anything else could inject text into logs or headers.
_SAFE_REQUEST_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}")


def new_request_id() -> str:
    """Return a fresh request id (32 lowercase hex characters)."""
    return uuid.uuid4().hex


def accepted_request_id(supplied: str | None) -> str:
    """Return ``supplied`` when it is a safe token, otherwise a fresh id."""
    if supplied is not None and _SAFE_REQUEST_ID.fullmatch(supplied):
        return supplied
    return new_request_id()


def request_id_of(request: Request) -> str | None:
    """The id the middleware assigned to ``request``; ``None`` outside the middleware."""
    value = getattr(request.state, REQUEST_ID_STATE, None)
    return value if isinstance(value, str) else None


class RequestIdMiddleware:
    """Pure ASGI middleware that assigns the request id and adds it to every response."""

    def __init__(self, app: ASGIApp) -> None:
        self._app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Assign the id to an HTTP request and set the header on its response."""
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        request = Request(scope)
        request_id = accepted_request_id(request.headers.get(REQUEST_ID_HEADER))
        # `request.state` writes into `scope["state"]`, which every inner layer shares.
        setattr(request.state, REQUEST_ID_STATE, request_id)

        async def send_with_request_id(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = [
                    (name, value)
                    for name, value in message.get("headers", [])
                    if name.lower() != _REQUEST_ID_HEADER_RAW
                ]
                headers.append((_REQUEST_ID_HEADER_RAW, request_id.encode("latin-1")))
                message["headers"] = headers
            await send(message)

        await self._app(scope, receive, send_with_request_id)
