"""``TlsInspector``: certificate parsing, SNI and verification, non-fatal failures (§7.3).

No real network: every test injects a fake ``open_connection`` that records its arguments and
returns a fake stream whose ``ssl_object`` presents a decoded certificate, or raises.
"""

import asyncio
import logging
import socket
import ssl
from collections.abc import Callable, Mapping
from datetime import UTC, datetime

import pytest

from pulseops.domain.tls_policy import NOT_APPLICABLE, TlsObservation
from pulseops.probes import tls
from pulseops.probes.result import ProbeSpec
from pulseops.probes.tls import (
    CERT_HAS_EXPIRED,
    TlsInspector,
    certificate_expiry,
    is_tls_target,
    open_tls_connection,  # the real connector: imported before the autouse fixture swaps it
    verifying_context,
)

LOGGER = "pulseops.probes.tls"
NOT_AFTER = "Feb 19 12:00:00 2027 GMT"
EXPIRES_AT = datetime(2027, 2, 19, 12, 0, tzinfo=UTC)


class FakeSslObject:
    def __init__(self, certificate: Mapping[str, object] | None) -> None:
        self.certificate = certificate

    def getpeercert(self) -> Mapping[str, object] | None:
        return self.certificate


class FakeWriter:
    def __init__(self, ssl_object: FakeSslObject | None) -> None:
        self.ssl_object = ssl_object
        self.closed = False

    def get_extra_info(self, name: str) -> FakeSslObject | None:
        assert name == "ssl_object"
        return self.ssl_object

    def close(self) -> None:
        self.closed = True


class FakeConnector:
    """Stands in for ``asyncio.open_connection`` and remembers how it was called."""

    def __init__(
        self,
        certificate: Mapping[str, object] | None = None,
        *,
        error: BaseException | None = None,
        hang: bool = False,
        ssl_object: bool = True,
    ) -> None:
        self.writer = FakeWriter(FakeSslObject(certificate) if ssl_object else None)
        self.error = error
        self.hang = hang
        self.calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

    async def __call__(self, *args: object, **kwargs: object) -> tuple[None, FakeWriter]:
        self.calls.append((args, kwargs))
        if self.hang:
            await asyncio.Event().wait()  # never set: only the deadline ends it
        if self.error is not None:
            raise self.error
        return None, self.writer


def make_inspector(connector: FakeConnector) -> TlsInspector:
    return TlsInspector(max_concurrent=2, context=verifying_context(), open_connection=connector)


def spec(url: str = "https://payments.example.test/health", **values: object) -> ProbeSpec:
    return ProbeSpec(url=url, **values)


def _failures(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if getattr(r, "event", None) == "tls.inspection_failed"]


def _expired_error() -> ssl.SSLCertVerificationError:
    error = ssl.SSLCertVerificationError(1, "certificate verify failed: certificate has expired")
    error.verify_code = CERT_HAS_EXPIRED
    return error


# --- parsing -------------------------------------------------------------------------------


def test_certificate_expiry_parses_not_after_as_aware_utc():
    expires_at = certificate_expiry({"notAfter": NOT_AFTER, "subject": ()})

    assert expires_at == EXPIRES_AT
    assert expires_at.tzinfo is UTC


@pytest.mark.parametrize(
    "certificate",
    [{}, {"notAfter": None}, {"notAfter": 1767225600}, {"notAfter": "next tuesday"}],
)
def test_certificate_expiry_rejects_a_missing_or_malformed_not_after(
    certificate: Mapping[str, object],
):
    with pytest.raises(ValueError, match=r"notAfter|time data"):
        certificate_expiry(certificate)


@pytest.mark.parametrize(
    ("url", "verify_tls", "inspected"),
    [
        ("https://a.example.test/", True, True),
        ("HTTPS://a.example.test/", True, True),
        ("http://a.example.test/", True, False),
        ("https://a.example.test/", False, False),
    ],
)
def test_only_https_targets_with_verification_are_inspected(
    url: str, verify_tls: bool, inspected: bool
):
    assert is_tls_target(spec(url, verify_tls=verify_tls)) is inspected


def test_the_verifying_context_requires_a_valid_chain_and_hostname():
    context = verifying_context()

    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.check_hostname is True


# --- inspection ----------------------------------------------------------------------------


async def test_inspect_reads_the_leaf_expiry_over_a_verified_sni_handshake():
    connector = FakeConnector({"notAfter": NOT_AFTER})
    inspector = make_inspector(connector)

    observation = await inspector.inspect(spec())

    assert observation == TlsObservation(applicable=True, expires_at=EXPIRES_AT)
    [(args, kwargs)] = connector.calls
    assert args == ("payments.example.test", 443)
    assert kwargs["server_hostname"] == "payments.example.test"  # SNI and hostname check
    context = kwargs["ssl"]
    assert isinstance(context, ssl.SSLContext)
    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert connector.writer.closed


async def test_inspect_uses_the_url_port():
    connector = FakeConnector({"notAfter": NOT_AFTER})

    await make_inspector(connector).inspect(spec("https://payments.example.test:8443/health"))

    [(args, _)] = connector.calls
    assert args == ("payments.example.test", 8443)


async def test_the_default_context_is_built_once_on_first_use():
    connector = FakeConnector({"notAfter": NOT_AFTER})
    inspector = TlsInspector(max_concurrent=1, open_connection=connector)

    await inspector.inspect(spec())
    await inspector.inspect(spec())

    first, second = (kwargs["ssl"] for _, kwargs in connector.calls)
    assert isinstance(first, ssl.SSLContext)
    assert first is second
    assert first.check_hostname is True


@pytest.mark.parametrize(
    "target",
    [spec("http://payments.example.test/health"), spec(verify_tls=False)],
    ids=["http", "verify-off"],
)
async def test_targets_that_are_not_inspected_never_connect(target: ProbeSpec):
    connector = FakeConnector({"notAfter": NOT_AFTER})

    observation = await make_inspector(connector).inspect(target)

    assert observation is NOT_APPLICABLE
    assert connector.calls == []


async def test_a_certificate_rejected_as_expired_is_reported_as_expired(
    caplog: pytest.LogCaptureFixture,
):
    connector = FakeConnector(error=_expired_error())

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        observation = await make_inspector(connector).inspect(spec())

    assert observation == TlsObservation(applicable=True, rejected_as_expired=True)
    assert _failures(caplog) == []


def _hostname_mismatch() -> ssl.SSLCertVerificationError:
    error = ssl.SSLCertVerificationError(1, "certificate verify failed: Hostname mismatch")
    error.verify_code = 62  # X509_V_ERR_HOSTNAME_MISMATCH
    return error


FAILURES: list[tuple[str, Callable[[], BaseException]]] = [
    ("hostname_mismatch", _hostname_mismatch),
    ("refused", lambda: ConnectionRefusedError(111, "Connection refused")),
    ("dns", lambda: socket.gaierror(-2, "Name or service not known")),
    ("handshake", lambda: ssl.SSLError(1, "wrong version number")),
    ("internal", lambda: RuntimeError("unexpected")),
]


@pytest.mark.parametrize(("name", "make_error"), FAILURES, ids=[name for name, _ in FAILURES])
async def test_connection_failures_are_logged_and_return_none(
    caplog: pytest.LogCaptureFixture, name: str, make_error: Callable[[], BaseException]
):
    error = make_error()
    connector = FakeConnector(error=error)

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        observation = await make_inspector(connector).inspect(spec())

    assert observation is None
    [record] = _failures(caplog)
    assert record.levelno == logging.WARNING
    fields = getattr(record, "pulseops_fields", {})
    assert fields == {"host": "payments.example.test", "error_class": type(error).__name__}
    # Only the unexpected error carries a traceback (the inspector's final fallback, §9.3).
    assert bool(record.exc_info) is (name == "internal")


async def test_the_deadline_bounds_a_hanging_handshake(caplog: pytest.LogCaptureFixture):
    connector = FakeConnector(hang=True)

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        # A 1 ms deadline fires on the event loop; nothing sleeps.
        observation = await make_inspector(connector).inspect(spec(timeout_seconds=0.001))

    assert observation is None
    [record] = _failures(caplog)
    assert getattr(record, "pulseops_fields", {})["error_class"] == "TimeoutError"


@pytest.mark.parametrize(
    ("connector", "url"),
    [
        (FakeConnector({"subject": ()}), "https://payments.example.test/"),
        (FakeConnector({}), "https://payments.example.test/"),
        (FakeConnector(ssl_object=False), "https://payments.example.test/"),
        (FakeConnector({"notAfter": NOT_AFTER}), "https://payments.example.test:99999/"),
    ],
    ids=["no-not-after", "empty-certificate", "no-ssl-object", "bad-port"],
)
async def test_unusable_certificates_and_urls_are_logged_and_return_none(
    caplog: pytest.LogCaptureFixture, connector: FakeConnector, url: str
):
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        observation = await make_inspector(connector).inspect(spec(url))

    assert observation is None
    [record] = _failures(caplog)
    assert getattr(record, "pulseops_fields", {})["error_class"] == "ValueError"


async def test_a_failed_inspection_never_logs_the_full_url(caplog: pytest.LogCaptureFixture):
    connector = FakeConnector(error=ConnectionResetError(104, "reset"))
    url = "https://payments.example.test/health?token=secret-query-token"

    with caplog.at_level(logging.WARNING, logger=LOGGER):
        await make_inspector(connector).inspect(spec(url))

    assert "secret-query-token" not in caplog.text
    assert _failures(caplog)


async def test_cancellation_propagates():
    connector = FakeConnector(hang=True)
    task = asyncio.create_task(make_inspector(connector).inspect(spec()))
    await asyncio.sleep(0)  # let the task reach the hanging connect

    task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await task


# --- the connector -------------------------------------------------------------------------


async def test_open_tls_connection_opens_an_asyncio_stream_with_sni(
    monkeypatch: pytest.MonkeyPatch,
):
    calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

    async def fake_open_connection(*args: object, **kwargs: object) -> tuple[str, str]:
        calls.append((args, kwargs))
        return "reader", "writer"

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)
    context = verifying_context()

    streams = await open_tls_connection(
        "payments.example.test", 443, ssl=context, server_hostname="payments.example.test"
    )

    assert streams == ("reader", "writer")
    assert calls == [
        (
            ("payments.example.test", 443),
            {"ssl": context, "server_hostname": "payments.example.test"},
        )
    ]


async def test_an_inspector_without_a_connector_uses_the_module_connector(
    monkeypatch: pytest.MonkeyPatch,
):
    connector = FakeConnector({"notAfter": NOT_AFTER})
    monkeypatch.setattr(tls, "open_tls_connection", connector)

    observation = await TlsInspector(max_concurrent=1).inspect(spec())

    assert observation == TlsObservation(applicable=True, expires_at=EXPIRES_AT)
    assert len(connector.calls) == 1


async def test_tests_never_reach_the_network(caplog: pytest.LogCaptureFixture):
    # The autouse fixture in tests/conftest.py refuses every real TLS connection.
    with caplog.at_level(logging.WARNING, logger=LOGGER):
        observation = await TlsInspector(max_concurrent=1).inspect(spec())

    assert observation is None
    [record] = _failures(caplog)
    assert getattr(record, "pulseops_fields", {})["error_class"] == "ConnectionRefusedError"
