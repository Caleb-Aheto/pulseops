"""HttpProber and ProbeHttpClients (ARCHITECTURE §7.1, §7.2).

Every request is answered by respx (``assert_all_mocked=True``); nothing touches the network or
a database. Time is fake: ``FakeMonotonic`` drives durations and the retry budget, ``FakeSleep``
records backoffs without waiting, and the wall clock is the shared ``FrozenClock``.
"""

import asyncio
import logging
import ssl
from collections.abc import AsyncIterator, Callable, Iterator
from datetime import timedelta

import httpx
import pytest
import respx
from tests.conftest import FrozenClock

from pulseops import __version__
from pulseops.core.config import Settings
from pulseops.domain.enums import HttpMethod, ProbeOutcome
from pulseops.probes.http import USER_AGENT, HttpProber, ProbeHttpClients
from pulseops.probes.result import (
    CONNECT_ERROR,
    CONNECT_TIMEOUT,
    DEADLINE_EXCEEDED,
    INTERNAL,
    INVALID_URL,
    KEYWORD_MISSING,
    POOL_TIMEOUT,
    PROTOCOL_ERROR,
    READ_TIMEOUT,
    STATUS_MISMATCH,
    TLS_ERROR,
    TOO_MANY_REDIRECTS,
    TRANSPORT_ERROR,
    WRITE_TIMEOUT,
    ProbeSpec,
)

URL = "https://service.test/health"


class FakeMonotonic:
    """A monotonic clock that only moves when told to."""

    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class FakeSleep:
    """Records each backoff and advances both fake clocks instead of waiting."""

    def __init__(self, monotonic: FakeMonotonic, clock: FrozenClock) -> None:
        self.calls: list[float] = []
        self._monotonic = monotonic
        self._clock = clock

    async def __call__(self, seconds: float) -> None:
        self.calls.append(seconds)
        self._monotonic.advance(seconds)
        self._clock.advance(seconds)


class TrackingStream(httpx.AsyncByteStream):
    """A response body that records how many chunks were consumed."""

    def __init__(self, *chunks: bytes) -> None:
        self._chunks = chunks
        self.consumed = 0

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            self.consumed += 1
            yield chunk


type ProberFactory = Callable[..., HttpProber]


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    """A respx router that fails on any unmocked request."""
    with respx.mock(assert_all_mocked=True, assert_all_called=False) as mock:
        yield mock


@pytest.fixture
def monotonic() -> FakeMonotonic:
    return FakeMonotonic()


@pytest.fixture
def fake_sleep(monotonic: FakeMonotonic, frozen_clock: FrozenClock) -> FakeSleep:
    return FakeSleep(monotonic, frozen_clock)


@pytest.fixture(scope="module")
def empty_trust_store() -> ssl.SSLContext:
    """A verifying TLS context that trusts nothing: cheap to build, fails any real handshake.

    respx answers every request, so no handshake runs; loading a CA bundle per test would only
    slow the module down.
    """
    return ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)


@pytest.fixture
async def fake_clients(
    empty_trust_store: ssl.SSLContext,
) -> AsyncIterator[tuple[httpx.AsyncClient, httpx.AsyncClient]]:
    """Two clients told apart by a header, so tests can see which one the prober used.

    ``trust_env=False`` keeps the developer's proxy settings out of the tests (and skips the
    slow proxy lookup on Windows).
    """
    async with (
        httpx.AsyncClient(
            verify=empty_trust_store, trust_env=False, headers={"X-Client": "verified"}
        ) as verified,
        httpx.AsyncClient(
            verify=empty_trust_store, trust_env=False, headers={"X-Client": "unverified"}
        ) as unverified,
    ):
        yield verified, unverified


@pytest.fixture
def make_prober(
    fake_clients: tuple[httpx.AsyncClient, httpx.AsyncClient],
    frozen_clock: FrozenClock,
    fake_sleep: FakeSleep,
    monotonic: FakeMonotonic,
) -> ProberFactory:
    """Build an ``HttpProber`` on the fakes; keyword arguments override ``Settings`` fields."""

    def build(**overrides: object) -> HttpProber:
        values: dict[str, object] = {"probe_retries": 1, "probe_retry_backoff_seconds": 0.5}
        values.update(overrides)
        settings = Settings(_env_file=None, env="test", **values)  # type: ignore[arg-type] - test overrides
        verified, unverified = fake_clients
        return HttpProber(
            verified_client=verified,
            unverified_client=unverified,
            settings=settings,
            clock=frozen_clock,
            sleep=fake_sleep,
            monotonic=monotonic,
        )

    return build


def spec(**overrides: object) -> ProbeSpec:
    """A GET spec for ``URL`` with a 10 s timeout and a 60 s interval, plus ``overrides``."""
    return ProbeSpec(**{"url": URL, **overrides})  # type: ignore[arg-type] - test overrides


# --------------------------------------------------------------------------- §7.2, row by row


async def test_expected_status_is_success(
    router: respx.MockRouter, make_prober: ProberFactory, fake_sleep: FakeSleep
):
    route = router.get(URL).respond(200)

    result = await make_prober().probe(spec())

    assert result.outcome is ProbeOutcome.SUCCESS
    assert result.error_type is None
    assert result.error_message is None
    assert result.status_code == 200
    assert result.attempts == 1
    assert route.call_count == 1
    assert fake_sleep.calls == []


async def test_any_listed_status_is_success(router: respx.MockRouter, make_prober: ProberFactory):
    router.get(URL).respond(204)

    result = await make_prober().probe(spec(expected_status_codes=frozenset({200, 204})))

    assert result.outcome is ProbeOutcome.SUCCESS
    assert result.status_code == 204


async def test_unexpected_status_is_status_mismatch_and_never_retried(
    router: respx.MockRouter, make_prober: ProberFactory, fake_sleep: FakeSleep
):
    route = router.get(URL).respond(503)

    result = await make_prober(probe_retries=3).probe(
        spec(expected_status_codes=frozenset({204, 200}))
    )

    assert result.outcome is ProbeOutcome.FAILURE
    assert result.error_type == STATUS_MISMATCH
    assert result.error_message == "Unexpected status 503; expected 200, 204"
    assert result.status_code == 503
    assert result.attempts == 1
    assert route.call_count == 1
    assert fake_sleep.calls == []


async def test_missing_keyword_is_keyword_missing_and_never_retried(
    router: respx.MockRouter, make_prober: ProberFactory, fake_sleep: FakeSleep
):
    route = router.get(URL).respond(200, content=b"status: degraded")

    result = await make_prober().probe(spec(keyword="healthy"))

    assert result.outcome is ProbeOutcome.FAILURE
    assert result.error_type == KEYWORD_MISSING
    assert result.status_code == 200
    assert result.attempts == 1
    assert route.call_count == 1
    assert fake_sleep.calls == []


async def test_redirect_loop_is_too_many_redirects_and_never_retried(
    router: respx.MockRouter, make_prober: ProberFactory, fake_sleep: FakeSleep
):
    router.get(URL).respond(302, headers={"Location": URL})

    result = await make_prober().probe(spec())

    assert result.outcome is ProbeOutcome.FAILURE
    assert result.error_type == TOO_MANY_REDIRECTS
    assert result.attempts == 1
    assert fake_sleep.calls == []


@pytest.mark.parametrize(
    ("side_effect", "outcome", "error_type", "retryable"),
    [
        pytest.param(
            httpx.ConnectTimeout("t"),
            ProbeOutcome.TIMEOUT,
            CONNECT_TIMEOUT,
            True,
            id="connect_timeout",
        ),
        pytest.param(
            httpx.ReadTimeout("t"), ProbeOutcome.TIMEOUT, READ_TIMEOUT, True, id="read_timeout"
        ),
        pytest.param(
            httpx.WriteTimeout("t"), ProbeOutcome.TIMEOUT, WRITE_TIMEOUT, True, id="write_timeout"
        ),
        pytest.param(
            httpx.PoolTimeout("t"), ProbeOutcome.TIMEOUT, POOL_TIMEOUT, True, id="pool_timeout"
        ),
        pytest.param(
            httpx.ConnectError("[Errno 11001] getaddrinfo failed"),
            ProbeOutcome.ERROR,
            CONNECT_ERROR,
            True,
            id="connect_error_dns",
        ),
        pytest.param(
            httpx.ConnectError("refused"),
            ProbeOutcome.ERROR,
            CONNECT_ERROR,
            True,
            id="connect_error",
        ),
        pytest.param(
            httpx.RemoteProtocolError("server disconnected"),
            ProbeOutcome.ERROR,
            PROTOCOL_ERROR,
            True,
            id="remote_protocol_error",
        ),
        pytest.param(
            httpx.LocalProtocolError("illegal header"),
            ProbeOutcome.ERROR,
            PROTOCOL_ERROR,
            True,
            id="local_protocol_error",
        ),
        pytest.param(
            httpx.ReadError("reset"),
            ProbeOutcome.ERROR,
            TRANSPORT_ERROR,
            True,
            id="transport_error",
        ),
        pytest.param(
            httpx.UnsupportedProtocol("ftp"),
            ProbeOutcome.ERROR,
            INVALID_URL,
            False,
            id="unsupported_protocol",
        ),
        pytest.param(RuntimeError("bug"), ProbeOutcome.ERROR, INTERNAL, False, id="internal"),
        pytest.param(
            httpx.DecodingError("bad gzip"),
            ProbeOutcome.ERROR,
            INTERNAL,
            False,
            id="internal_unmapped_httpx_error",
        ),
    ],
)
async def test_exception_is_classified_with_its_retry_policy(
    router: respx.MockRouter,
    make_prober: ProberFactory,
    fake_sleep: FakeSleep,
    side_effect: Exception | Callable[[httpx.Request], httpx.Response],
    outcome: ProbeOutcome,
    error_type: str,
    retryable: bool,
):
    route = router.get(URL).mock(side_effect=side_effect)

    result = await make_prober(probe_retries=1).probe(spec())

    assert result.outcome is outcome
    assert result.error_type == error_type
    assert result.status_code is None
    expected_attempts = 2 if retryable else 1
    assert result.attempts == expected_attempts
    assert route.call_count == expected_attempts
    assert fake_sleep.calls == ([0.5] if retryable else [])


def _certificate_rejected(*, depth: int) -> Callable[[httpx.Request], httpx.Response]:
    """A handler failing like httpx does on a bad certificate.

    In production the chain is ``httpx.ConnectError`` <- ``httpcore.ConnectError`` <-
    ``ssl.SSLCertVerificationError``; ``depth=2`` reproduces that shape.
    """

    def handler(request: httpx.Request) -> httpx.Response:
        error: BaseException = ssl.SSLCertVerificationError(1, "certificate verify failed")
        for _ in range(depth - 1):
            wrapper = ConnectionError("connection layer failure")
            wrapper.__cause__ = error
            error = wrapper
        raise httpx.ConnectError("TLS handshake failed", request=request) from error

    return handler


@pytest.mark.parametrize("depth", [1, 2])
async def test_connect_error_caused_by_ssl_error_is_tls_error_and_never_retried(
    router: respx.MockRouter,
    frozen_clock: FrozenClock,
    fake_sleep: FakeSleep,
    monotonic: FakeMonotonic,
    depth: int,
):
    # respx re-raises every side-effect exception with `raise origin from SideEffectError`,
    # which overwrites `__cause__`, so the TLS cause cannot travel through a respx route.
    # httpx's own MockTransport passes the exception through untouched; the active respx
    # router still fails any request that would reach the network.
    calls: list[httpx.Request] = []
    handler = _certificate_rejected(depth=depth)

    def record(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return handler(request)

    settings = Settings(_env_file=None, env="test", probe_retries=3)
    async with httpx.AsyncClient(transport=httpx.MockTransport(record), trust_env=False) as client:
        prober = HttpProber(
            verified_client=client,
            unverified_client=client,
            settings=settings,
            clock=frozen_clock,
            sleep=fake_sleep,
            monotonic=monotonic,
        )
        result = await prober.probe(spec())

    assert result.outcome is ProbeOutcome.ERROR
    assert result.error_type == TLS_ERROR
    assert result.attempts == 1
    assert len(calls) == 1
    assert fake_sleep.calls == []
    assert router.calls.call_count == 0


async def test_deadline_exceeded_is_a_retryable_timeout(
    router: respx.MockRouter, make_prober: ProberFactory, fake_sleep: FakeSleep
):
    requests: list[httpx.Request] = []

    async def hang(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        await asyncio.Event().wait()  # never set: only the asyncio.timeout deadline ends it
        raise AssertionError("the deadline must cancel this request")

    router.get(URL).mock(side_effect=hang)

    # A 1 ms deadline fires on the event loop; nothing sleeps.
    result = await make_prober(probe_retries=1).probe(spec(timeout_seconds=0.001))

    assert result.outcome is ProbeOutcome.TIMEOUT
    assert result.error_type == DEADLINE_EXCEEDED
    assert result.attempts == 2
    assert len(requests) == 2
    assert fake_sleep.calls == [0.5]


async def test_invalid_url_is_not_retried(
    router: respx.MockRouter, make_prober: ProberFactory, fake_sleep: FakeSleep
):
    result = await make_prober(probe_retries=3).probe(spec(url="http://[::1"))

    assert result.outcome is ProbeOutcome.ERROR
    assert result.error_type == INVALID_URL
    assert result.attempts == 1
    assert fake_sleep.calls == []
    assert router.calls.call_count == 0


async def test_internal_error_is_logged_with_traceback(
    router: respx.MockRouter, make_prober: ProberFactory, caplog: pytest.LogCaptureFixture
):
    router.get(URL).mock(side_effect=RuntimeError("bug in a hook"))

    with caplog.at_level(logging.ERROR, logger="pulseops.probes.http"):
        result = await make_prober().probe(spec())

    assert result.error_type == INTERNAL
    assert result.error_message == "RuntimeError: bug in a hook"
    [record] = caplog.records
    assert record.getMessage() == "probe.internal_error"
    assert record.exc_info is not None
    assert record.exc_info[0] is RuntimeError


async def test_cancelled_error_propagates_out_of_probe(
    router: respx.MockRouter, make_prober: ProberFactory, fake_sleep: FakeSleep
):
    calls: list[httpx.Request] = []

    def cancel(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        raise asyncio.CancelledError

    # A function, not an instance: respx treats a BaseException instance as a response, and
    # it does not record a call that ends in one, so the side effect counts its own calls.
    router.get(URL).mock(side_effect=cancel)

    with pytest.raises(asyncio.CancelledError):
        await make_prober(probe_retries=3).probe(spec())

    assert len(calls) == 1
    assert fake_sleep.calls == []


# --------------------------------------------------------------------------- retries (§7.1)


async def test_transient_connect_error_then_200_succeeds_on_second_attempt(
    router: respx.MockRouter, make_prober: ProberFactory, fake_sleep: FakeSleep
):
    route = router.get(URL).mock(side_effect=[httpx.ConnectError("refused"), httpx.Response(200)])

    result = await make_prober(probe_retries=1, probe_retry_backoff_seconds=0.5).probe(spec())

    assert result.outcome is ProbeOutcome.SUCCESS
    assert result.error_type is None
    assert result.attempts == 2
    assert route.call_count == 2
    assert fake_sleep.calls == [0.5]


async def test_backoff_doubles_until_retries_are_exhausted(
    router: respx.MockRouter, make_prober: ProberFactory, fake_sleep: FakeSleep
):
    router.get(URL).mock(side_effect=httpx.ConnectError("refused"))

    result = await make_prober(probe_retries=3, probe_retry_backoff_seconds=0.5).probe(spec())

    assert result.outcome is ProbeOutcome.ERROR
    assert result.error_type == CONNECT_ERROR
    assert result.attempts == 4
    assert fake_sleep.calls == [0.5, 1.0, 2.0]


async def test_zero_retries_never_retries(
    router: respx.MockRouter, make_prober: ProberFactory, fake_sleep: FakeSleep
):
    router.get(URL).mock(side_effect=httpx.ConnectError("refused"))

    result = await make_prober(probe_retries=0).probe(spec())

    assert result.attempts == 1
    assert fake_sleep.calls == []


@pytest.mark.parametrize(
    ("first_attempt_seconds", "retried"),
    [
        # interval 20 s → budget 16 s; backoff 0.5 s + timeout 5 s leaves 10.5 s for the attempt.
        pytest.param(10.4, True, id="elapsed+backoff+timeout below budget"),
        pytest.param(10.5, False, id="elapsed+backoff+timeout equals budget"),
        pytest.param(12.0, False, id="elapsed+backoff+timeout above budget"),
    ],
)
async def test_retry_only_when_it_fits_the_interval_budget(
    router: respx.MockRouter,
    make_prober: ProberFactory,
    fake_sleep: FakeSleep,
    monotonic: FakeMonotonic,
    first_attempt_seconds: float,
    retried: bool,
):
    def slow_refusal(request: httpx.Request) -> httpx.Response:
        monotonic.advance(first_attempt_seconds)
        raise httpx.ConnectError("refused", request=request)

    router.get(URL).mock(side_effect=[slow_refusal, httpx.Response(200)])

    result = await make_prober(probe_retries=1, probe_retry_backoff_seconds=0.5).probe(
        spec(timeout_seconds=5.0, interval_seconds=20)
    )

    assert result.attempts == (2 if retried else 1)
    assert fake_sleep.calls == ([0.5] if retried else [])
    assert result.outcome is (ProbeOutcome.SUCCESS if retried else ProbeOutcome.ERROR)


# --------------------------------------------------------------------------- body handling


async def test_keyword_found_within_the_body_cap_is_success(
    router: respx.MockRouter, make_prober: ProberFactory
):
    body = TrackingStream(b"status: hea", b"lthy\n", b"tail")
    router.get(URL).respond(200, stream=body)

    result = await make_prober().probe(spec(keyword="healthy"))

    assert result.outcome is ProbeOutcome.SUCCESS
    assert result.response_bytes == len(b"status: healthy\ntail")


async def test_keyword_beyond_the_body_cap_is_keyword_missing(
    router: respx.MockRouter, make_prober: ProberFactory
):
    router.get(URL).respond(200, content=b"x" * 32 + b"healthy")

    result = await make_prober(probe_max_body_bytes=32).probe(spec(keyword="healthy"))

    assert result.outcome is ProbeOutcome.FAILURE
    assert result.error_type == KEYWORD_MISSING
    assert result.error_message == "Keyword 'healthy' not found in the first 32 bytes of the body"
    assert result.response_bytes == 32


async def test_body_streaming_stops_at_the_cap(
    router: respx.MockRouter, make_prober: ProberFactory
):
    body = TrackingStream(b"a" * 16, b"b" * 16, b"c" * 16)
    router.get(URL).respond(200, stream=body)

    result = await make_prober(probe_max_body_bytes=16).probe(spec(keyword="zzz"))

    assert result.error_type == KEYWORD_MISSING
    assert result.response_bytes == 16
    assert body.consumed == 1


async def test_body_is_decoded_with_replacement_characters(
    router: respx.MockRouter, make_prober: ProberFactory
):
    router.get(URL).respond(
        200, content=b"\xff\xfe ok", headers={"Content-Type": "text/plain; charset=utf-8"}
    )

    result = await make_prober().probe(spec(keyword="ok"))

    assert result.outcome is ProbeOutcome.SUCCESS


async def test_head_probe_never_reads_the_body(
    router: respx.MockRouter, make_prober: ProberFactory
):
    body = TrackingStream(b"never read")
    router.head(URL).respond(200, stream=body, headers={"Content-Length": "1234"})

    result = await make_prober().probe(spec(method=HttpMethod.HEAD))

    assert result.outcome is ProbeOutcome.SUCCESS
    assert body.consumed == 0
    assert result.response_bytes == 1234


async def test_get_without_keyword_never_reads_the_body(
    router: respx.MockRouter, make_prober: ProberFactory
):
    body = TrackingStream(b"never read")
    router.get(URL).respond(200, stream=body)

    result = await make_prober().probe(spec())

    assert result.outcome is ProbeOutcome.SUCCESS
    assert body.consumed == 0
    assert result.response_bytes is None


# --------------------------------------------------------------------------- result fields


async def test_error_message_is_truncated_to_1024_characters(
    router: respx.MockRouter, make_prober: ProberFactory
):
    router.get(URL).mock(side_effect=httpx.ConnectError("x" * 5000))

    result = await make_prober(probe_retries=0).probe(spec())

    assert result.error_message is not None
    assert len(result.error_message) == 1024
    assert result.error_message.startswith("ConnectError: xxx")


async def test_duration_reflects_the_final_attempt_only(
    router: respx.MockRouter,
    make_prober: ProberFactory,
    monotonic: FakeMonotonic,
    frozen_clock: FrozenClock,
):
    def slow_refusal(request: httpx.Request) -> httpx.Response:
        monotonic.advance(2.0)
        raise httpx.ConnectError("refused", request=request)

    def quick_success(request: httpx.Request) -> httpx.Response:
        monotonic.advance(0.25)
        return httpx.Response(200)

    router.get(URL).mock(side_effect=[slow_refusal, quick_success])
    started = frozen_clock.now()

    result = await make_prober(probe_retries=1, probe_retry_backoff_seconds=0.5).probe(spec())

    assert result.attempts == 2
    assert result.duration_ms == 250
    assert result.started_at == started
    # Only the fake sleep moves the frozen wall clock.
    assert result.finished_at - result.started_at == timedelta(seconds=0.5)


# --------------------------------------------------------------------------- request shape


async def test_request_carries_the_pulseops_user_agent(
    router: respx.MockRouter, make_prober: ProberFactory
):
    route = router.get(URL).respond(200)

    await make_prober().probe(spec())

    user_agent = route.calls.last.request.headers["User-Agent"]
    assert user_agent == f"pulseops/{__version__} (+synthetic-probe)"


async def test_timeout_is_set_per_request(router: respx.MockRouter, make_prober: ProberFactory):
    route = router.get(URL).respond(200)

    await make_prober().probe(spec(timeout_seconds=7.0))

    timeouts = route.calls.last.request.extensions["timeout"]
    assert timeouts == {"connect": 7.0, "read": 7.0, "write": 7.0, "pool": 7.0}


@pytest.mark.parametrize(("verify_tls", "client"), [(True, "verified"), (False, "unverified")])
async def test_verify_tls_selects_the_matching_client(
    router: respx.MockRouter, make_prober: ProberFactory, verify_tls: bool, client: str
):
    route = router.get(URL).respond(200)

    await make_prober().probe(spec(verify_tls=verify_tls))

    assert route.calls.last.request.headers["X-Client"] == client


async def test_redirects_are_followed_when_enabled(
    router: respx.MockRouter, make_prober: ProberFactory
):
    router.get(URL).respond(301, headers={"Location": "https://service.test/moved"})
    router.get("https://service.test/moved").respond(200)

    result = await make_prober().probe(spec(follow_redirects=True))

    assert result.outcome is ProbeOutcome.SUCCESS
    assert result.status_code == 200


async def test_redirects_are_not_followed_when_disabled(
    router: respx.MockRouter, make_prober: ProberFactory
):
    router.get(URL).respond(301, headers={"Location": "https://service.test/moved"})
    target = router.get("https://service.test/moved").respond(200)

    result = await make_prober().probe(spec(follow_redirects=False))

    assert result.outcome is ProbeOutcome.FAILURE
    assert result.error_type == STATUS_MISMATCH
    assert result.status_code == 301
    assert target.call_count == 0


@pytest.mark.parametrize(("limit", "expected_peak"), [(1, 1), (2, 2)])
async def test_semaphore_bounds_concurrent_requests(
    router: respx.MockRouter, make_prober: ProberFactory, limit: int, expected_peak: int
):
    in_flight = 0
    peak = 0

    async def observe(request: httpx.Request) -> httpx.Response:
        nonlocal in_flight, peak
        in_flight += 1
        peak = max(peak, in_flight)
        for _ in range(3):
            await asyncio.sleep(0)  # yield to the other probes; no time passes
        in_flight -= 1
        return httpx.Response(200)

    router.get(URL).mock(side_effect=observe)
    prober = make_prober(max_concurrent_probes=limit)

    results = await asyncio.gather(*(prober.probe(spec()) for _ in range(4)))

    assert [r.outcome for r in results] == [ProbeOutcome.SUCCESS] * 4
    assert peak == expected_peak


# --------------------------------------------------------------------------- ProbeHttpClients


async def test_probe_http_clients_own_a_verifying_and_a_non_verifying_client():
    settings = Settings(_env_file=None, env="test", max_concurrent_probes=7)

    async with ProbeHttpClients(settings) as clients:
        verified, unverified = clients.verified, clients.unverified
        # httpx exposes TLS verification and pool limits only on its transport internals.
        verified_pool = verified._transport._pool  # type: ignore[attr-defined] - httpx internals
        unverified_pool = unverified._transport._pool  # type: ignore[attr-defined] - httpx internals
        assert verified_pool._ssl_context.verify_mode is ssl.CERT_REQUIRED
        assert unverified_pool._ssl_context.verify_mode is ssl.CERT_NONE
        assert verified_pool._max_connections == 7
        assert unverified_pool._max_connections == 7
        assert verified.headers["User-Agent"] == USER_AGENT
        assert unverified.headers["User-Agent"] == USER_AGENT

    assert verified.is_closed
    assert unverified.is_closed


async def test_probe_http_clients_feed_a_working_prober(
    router: respx.MockRouter, frozen_clock: FrozenClock, fake_sleep: FakeSleep
):
    settings = Settings(_env_file=None, env="test")
    router.get(URL).respond(200)

    async with ProbeHttpClients(settings) as clients:
        prober = HttpProber(
            verified_client=clients.verified,
            unverified_client=clients.unverified,
            settings=settings,
            clock=frozen_clock,
            sleep=fake_sleep,
        )
        result = await prober.probe(spec())

    assert result.outcome is ProbeOutcome.SUCCESS


async def test_probe_http_clients_are_unavailable_outside_the_context():
    clients = ProbeHttpClients(Settings(_env_file=None, env="test"))

    with pytest.raises(RuntimeError, match="not open"):
        _ = clients.verified
    with pytest.raises(RuntimeError, match="not open"):
        _ = clients.unverified


async def test_probe_http_clients_cannot_be_opened_twice():
    clients = ProbeHttpClients(Settings(_env_file=None, env="test"))

    async with clients:
        with pytest.raises(RuntimeError, match="already open"):
            await clients.__aenter__()
