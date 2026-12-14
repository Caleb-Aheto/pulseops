"""Unit tests for the byte-limited ASGI ``receive`` behind the audit upload (§12.1, §15).

The end-to-end 413 behaviour is covered in ``tests/api/routers/test_audits.py``.
"""

from collections.abc import MutableMapping
from typing import Any

import pytest

from pulseops.api.uploads import ByteLimitedReceive, Receive, too_large
from pulseops.core.errors import PayloadTooLargeError


def scripted(*messages: MutableMapping[str, Any]) -> Receive:
    """An ASGI ``receive`` that returns ``messages`` in order."""
    queue = list(messages)

    async def receive() -> MutableMapping[str, Any]:
        return queue.pop(0)

    return receive


def body(data: bytes, *, more: bool = True) -> dict[str, Any]:
    return {"type": "http.request", "body": data, "more_body": more}


async def test_counts_body_bytes_up_to_the_limit():
    receive = ByteLimitedReceive(
        scripted(body(b"a" * 6), body(b"b" * 4, more=False)), limit=10, max_bytes=8
    )

    assert (await receive())["body"] == b"a" * 6
    assert (await receive())["body"] == b"b" * 4
    assert receive.received == 10


async def test_raises_payload_too_large_once_the_limit_is_passed():
    receive = ByteLimitedReceive(scripted(body(b"a" * 6), body(b"b" * 5)), limit=10, max_bytes=8)
    await receive()

    with pytest.raises(PayloadTooLargeError) as exc_info:
        await receive()

    assert exc_info.value.code == "payload_too_large"
    assert "8-byte limit" in exc_info.value.detail


async def test_passes_non_body_messages_through_uncounted():
    receive = ByteLimitedReceive(scripted({"type": "http.disconnect"}), limit=0, max_bytes=0)

    assert await receive() == {"type": "http.disconnect"}
    assert receive.received == 0


async def test_a_body_message_without_a_body_counts_as_empty():
    receive = ByteLimitedReceive(scripted({"type": "http.request"}), limit=0, max_bytes=0)

    await receive()

    assert receive.received == 0


def test_too_large_names_the_cap():
    error = too_large(4096)

    assert error.http_status == 413
    assert error.detail == "The upload is larger than the 4096-byte limit."
