"""HTTP probe execution: hard deadline, retries and outcome classification (ARCHITECTURE §7).

``HttpProber.probe`` never raises, except ``asyncio.CancelledError``: every failure mode becomes
a ``ProbeResult`` (§9.3). It reads no database and owns no clients; ``ProbeHttpClients`` owns
the two shared ``httpx.AsyncClient`` instances.
"""

import asyncio
import logging
import ssl
import time
from collections.abc import Awaitable, Callable
from contextlib import AsyncExitStack, aclosing
from dataclasses import dataclass, replace
from types import TracebackType
from typing import Final, Self

import httpx

from pulseops import __version__
from pulseops.core.clock import Clock
from pulseops.core.config import Settings
from pulseops.core.logging import log_event
from pulseops.domain.enums import ProbeOutcome
from pulseops.probes.result import (
    CONNECT_ERROR,
    CONNECT_TIMEOUT,
    DEADLINE_EXCEEDED,
    INTERNAL,
    INVALID_URL,
    KEYWORD_MISSING,
    MAX_ERROR_MESSAGE_LENGTH,
    POOL_TIMEOUT,
    PROTOCOL_ERROR,
    READ_TIMEOUT,
    STATUS_MISMATCH,
    TLS_ERROR,
    TOO_MANY_REDIRECTS,
    TRANSPORT_ERROR,
    WRITE_TIMEOUT,
    ProbeResult,
    ProbeSpec,
)

logger = logging.getLogger(__name__)

USER_AGENT: Final = f"pulseops/{__version__} (+synthetic-probe)"
# A retry must fit, with its backoff and its own timeout, in this share of the interval (§7.1).
RETRY_BUDGET_FRACTION: Final = 0.8

type Sleep = Callable[[float], Awaitable[None]]
type Monotonic = Callable[[], float]

# httpx timeouts, most specific first (§7.2).
_TIMEOUT_TYPES: Final[tuple[tuple[type[httpx.TimeoutException], str], ...]] = (
    (httpx.ConnectTimeout, CONNECT_TIMEOUT),
    (httpx.ReadTimeout, READ_TIMEOUT),
    (httpx.WriteTimeout, WRITE_TIMEOUT),
    (httpx.PoolTimeout, POOL_TIMEOUT),
)

_NOT_OPEN: Final = "ProbeHttpClients is not open: use it as an async context manager"


class ProbeHttpClients:
    """Own the TLS-verifying and non-verifying clients every probe shares (§7.1).

    TLS verification is a client-level setting in httpx, so the process needs one client of
    each kind. Redirects and timeouts are set per request.
    """

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._stack: AsyncExitStack | None = None
        self._verified: httpx.AsyncClient | None = None
        self._unverified: httpx.AsyncClient | None = None

    @property
    def verified(self) -> httpx.AsyncClient:
        """The client that verifies TLS certificates."""
        if self._verified is None:
            raise RuntimeError(_NOT_OPEN)
        return self._verified

    @property
    def unverified(self) -> httpx.AsyncClient:
        """The client that skips TLS verification (monitors with ``verify_tls=False``)."""
        if self._unverified is None:
            raise RuntimeError(_NOT_OPEN)
        return self._unverified

    async def __aenter__(self) -> Self:
        """Open both clients; their connection limit is ``max_concurrent_probes``."""
        if self._stack is not None:
            msg = "ProbeHttpClients is already open"
            raise RuntimeError(msg)
        size = self._settings.max_concurrent_probes
        limits = httpx.Limits(max_connections=size, max_keepalive_connections=size)
        async with AsyncExitStack() as stack:
            verified = await stack.enter_async_context(_build_client(verify=True, limits=limits))
            unverified = await stack.enter_async_context(_build_client(verify=False, limits=limits))
            self._stack = stack.pop_all()
        self._verified, self._unverified = verified, unverified
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close both clients."""
        stack, self._stack = self._stack, None
        self._verified = self._unverified = None
        if stack is not None:
            await stack.aclose()


def _build_client(*, verify: bool, limits: httpx.Limits) -> httpx.AsyncClient:
    return httpx.AsyncClient(verify=verify, limits=limits, headers={"User-Agent": USER_AGENT})


@dataclass(frozen=True, slots=True)
class _Exchange:
    """What one request returned, before classification."""

    status_code: int
    body: str | None  # decoded body prefix; None when the body was not read
    response_bytes: int | None


@dataclass(frozen=True, slots=True)
class _Attempt:
    """The classified outcome of one attempt."""

    outcome: ProbeOutcome
    retryable: bool
    duration_ms: int = 0
    status_code: int | None = None
    error_type: str | None = None
    error_message: str | None = None
    response_bytes: int | None = None


class HttpProber:
    """Run HTTP probes with a hard deadline, bounded retries and §7.2 classification."""

    def __init__(
        self,
        *,
        verified_client: httpx.AsyncClient,
        unverified_client: httpx.AsyncClient,
        settings: Settings,
        clock: Clock,
        sleep: Sleep = asyncio.sleep,
        monotonic: Monotonic = time.perf_counter,
    ) -> None:
        self._verified = verified_client
        self._unverified = unverified_client
        self._settings = settings
        self._clock = clock
        self._sleep = sleep
        self._monotonic = monotonic
        # Bounds the network section only, never database work (§7.1).
        self._semaphore = asyncio.Semaphore(settings.max_concurrent_probes)

    async def probe(self, spec: ProbeSpec) -> ProbeResult:
        """Probe ``spec`` and classify the final attempt (§7.1, §7.2).

        Never raises, except ``asyncio.CancelledError``, which always propagates.
        """
        started_at = self._clock.now()
        probe_start = self._monotonic()
        attempt_number = 1
        while True:
            attempt = await self._attempt(spec)
            backoff = self._settings.probe_retry_backoff_seconds * 2 ** (attempt_number - 1)
            elapsed = self._monotonic() - probe_start
            if not self._may_retry(spec, attempt, attempt_number, elapsed, backoff):
                break
            await self._sleep(backoff)
            attempt_number += 1
        message = attempt.error_message
        return ProbeResult(
            outcome=attempt.outcome,
            status_code=attempt.status_code,
            error_type=attempt.error_type,
            error_message=None if message is None else message[:MAX_ERROR_MESSAGE_LENGTH],
            duration_ms=attempt.duration_ms,
            response_bytes=attempt.response_bytes,
            attempts=attempt_number,
            started_at=started_at,
            finished_at=self._clock.now(),
        )

    def _may_retry(
        self,
        spec: ProbeSpec,
        attempt: _Attempt,
        attempt_number: int,
        elapsed: float,
        backoff: float,
    ) -> bool:
        """Retry only retryable errors, within ``PROBE_RETRIES`` and the interval budget."""
        return (
            attempt.retryable
            and attempt_number <= self._settings.probe_retries
            and elapsed + backoff + spec.timeout_seconds
            < RETRY_BUDGET_FRACTION * spec.interval_seconds
        )

    async def _attempt(self, spec: ProbeSpec) -> _Attempt:
        """Send one request under the semaphore and the hard deadline, then classify it."""
        client = self._verified if spec.verify_tls else self._unverified
        async with self._semaphore:
            t0 = self._monotonic()
            try:
                async with asyncio.timeout(spec.timeout_seconds):
                    exchange = await self._exchange(client, spec)
            except TimeoutError:
                attempt = _Attempt(
                    ProbeOutcome.TIMEOUT,
                    retryable=True,
                    error_type=DEADLINE_EXCEEDED,
                    error_message=f"No complete response within {spec.timeout_seconds:g}s",
                )
            except (httpx.HTTPError, httpx.InvalidURL) as exc:
                attempt = _classify_httpx_error(exc) or _internal_error(exc)
            except Exception as exc:  # noqa: BLE001 - the prober's final fallback (§9.3); _internal_error logs the traceback
                attempt = _internal_error(exc)
            else:
                attempt = _classify_response(spec, exchange, self._settings.probe_max_body_bytes)
            duration_ms = max(0, round((self._monotonic() - t0) * 1000))
        return replace(attempt, duration_ms=duration_ms)

    async def _exchange(self, client: httpx.AsyncClient, spec: ProbeSpec) -> _Exchange:
        """Send the request; read the body only when a keyword must be found (§7.1)."""
        async with client.stream(
            spec.method.value,
            spec.url,
            headers={"User-Agent": USER_AGENT},
            follow_redirects=spec.follow_redirects,
            timeout=httpx.Timeout(spec.timeout_seconds),
        ) as response:
            if spec.keyword is None:
                return _Exchange(response.status_code, None, _declared_length(response))
            body = await _read_capped(response, self._settings.probe_max_body_bytes)
            text = body.decode(response.encoding or "utf-8", errors="replace")
            return _Exchange(response.status_code, text, len(body))


async def _read_capped(response: httpx.Response, cap: int) -> bytes:
    """Stream at most ``cap`` decoded body bytes, then stop reading."""
    buffer = bytearray()
    async with aclosing(response.aiter_bytes()) as chunks:
        async for chunk in chunks:
            buffer += chunk[: cap - len(buffer)]
            if len(buffer) >= cap:
                break
    return bytes(buffer)


def _declared_length(response: httpx.Response) -> int | None:
    """The ``Content-Length`` header as an int, when the body is not read."""
    value = response.headers.get("Content-Length", "")
    return int(value) if value.isdigit() else None


def _classify_response(spec: ProbeSpec, exchange: _Exchange, body_cap: int) -> _Attempt:
    """Rows 1-3 of §7.2: an HTTP answer is never retried."""
    status = exchange.status_code
    if status not in spec.expected_status_codes:
        expected = ", ".join(map(str, sorted(spec.expected_status_codes)))
        return _Attempt(
            ProbeOutcome.FAILURE,
            retryable=False,
            status_code=status,
            error_type=STATUS_MISMATCH,
            error_message=f"Unexpected status {status}; expected {expected}",
            response_bytes=exchange.response_bytes,
        )
    if spec.keyword is not None and spec.keyword not in (exchange.body or ""):
        return _Attempt(
            ProbeOutcome.FAILURE,
            retryable=False,
            status_code=status,
            error_type=KEYWORD_MISSING,
            error_message=(
                f"Keyword {spec.keyword!r} not found in the first {body_cap} bytes of the body"
            ),
            response_bytes=exchange.response_bytes,
        )
    return _Attempt(
        ProbeOutcome.SUCCESS,
        retryable=False,
        status_code=status,
        response_bytes=exchange.response_bytes,
    )


def _classify_httpx_error(exc: httpx.HTTPError | httpx.InvalidURL) -> _Attempt | None:
    """Map an httpx exception to its §7.2 row; ``None`` means "any other exception"."""
    message = _describe(exc)
    if isinstance(exc, httpx.TooManyRedirects):
        return _Attempt(
            ProbeOutcome.FAILURE, False, error_type=TOO_MANY_REDIRECTS, error_message=message
        )
    for timeout_type, error_type in _TIMEOUT_TYPES:
        if isinstance(exc, timeout_type):
            return _Attempt(
                ProbeOutcome.TIMEOUT, True, error_type=error_type, error_message=message
            )
    if isinstance(exc, httpx.ConnectError):
        if _caused_by_tls(exc):
            return _Attempt(ProbeOutcome.ERROR, False, error_type=TLS_ERROR, error_message=message)
        return _Attempt(ProbeOutcome.ERROR, True, error_type=CONNECT_ERROR, error_message=message)
    if isinstance(exc, httpx.RemoteProtocolError | httpx.LocalProtocolError):
        return _Attempt(ProbeOutcome.ERROR, True, error_type=PROTOCOL_ERROR, error_message=message)
    # `UnsupportedProtocol` is a `TransportError`: test it first.
    if isinstance(exc, httpx.InvalidURL | httpx.UnsupportedProtocol):
        return _Attempt(ProbeOutcome.ERROR, False, error_type=INVALID_URL, error_message=message)
    if isinstance(exc, httpx.TransportError):
        return _Attempt(ProbeOutcome.ERROR, True, error_type=TRANSPORT_ERROR, error_message=message)
    return None


def _internal_error(exc: Exception) -> _Attempt:
    """The last row of §7.2. Call it from an ``except`` block so the traceback is logged."""
    log_event(
        logger,
        "probe.internal_error",
        level=logging.ERROR,
        exc_info=True,
        error_class=type(exc).__name__,
    )
    return _Attempt(ProbeOutcome.ERROR, False, error_type=INTERNAL, error_message=_describe(exc))


def _caused_by_tls(exc: BaseException) -> bool:
    """Whether an ``ssl.SSLError`` sits in the cause/context chain of ``exc``."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        if isinstance(current, ssl.SSLError):
            return True
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return False


def _describe(exc: BaseException) -> str:
    """``"<ExceptionClass>: <message>"``, or the class alone when the message is empty."""
    text = str(exc)
    return f"{type(exc).__name__}: {text}" if text else type(exc).__name__
