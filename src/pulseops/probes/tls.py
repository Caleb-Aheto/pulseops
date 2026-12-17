"""TLS certificate expiry inspection for https monitors (ARCHITECTURE §7.3).

``TlsInspector.inspect`` opens one TLS connection to the monitor's host with SNI, full
certificate verification and hostname checking, under a hard deadline, reads the leaf
certificate's ``notAfter`` and closes the connection. It never raises, except
``asyncio.CancelledError``: a failed inspection is logged and returns ``None``, so it can
never change an HTTP probe's result (§9.3). The handshake uses the standard library
(``asyncio`` streams over ``ssl``); the CA bundle is httpx's, so the inspector trusts exactly
what the HTTP prober trusts.
"""

import asyncio
import logging
import ssl
from collections.abc import Awaitable, Mapping
from datetime import UTC, datetime
from typing import Final, Protocol
from urllib.parse import urlsplit

import httpx

from pulseops.core.logging import log_event
from pulseops.domain.tls_policy import NOT_APPLICABLE, TlsObservation
from pulseops.probes.result import ProbeSpec

logger = logging.getLogger(__name__)

HTTPS_DEFAULT_PORT: Final = 443
# OpenSSL's X509_V_ERR_CERT_HAS_EXPIRED: verification refused the certificate as expired.
CERT_HAS_EXPIRED: Final = 10

type Streams = tuple[asyncio.StreamReader, asyncio.StreamWriter]
type PeerCertificate = Mapping[str, object]


class OpenConnection(Protocol):
    """Opens a TLS stream to ``host:port``, like :func:`open_tls_connection`."""

    def __call__(
        self, host: str, port: int, *, ssl: ssl.SSLContext, server_hostname: str
    ) -> Awaitable[Streams]:
        """Connect and complete the TLS handshake."""
        ...


async def open_tls_connection(
    host: str, port: int, *, ssl: ssl.SSLContext, server_hostname: str
) -> Streams:
    """Connect to ``host:port`` and complete a TLS handshake: the inspector's only network I/O.

    ``server_hostname`` is sent as SNI and checked against the certificate.
    """
    return await asyncio.open_connection(host, port, ssl=ssl, server_hostname=server_hostname)


class CertificateInspector(Protocol):
    """Reads the expiry of a probe target's TLS certificate (§7.3)."""

    async def inspect(self, spec: ProbeSpec) -> TlsObservation | None:
        """What ``spec``'s certificate says, ``NOT_APPLICABLE``, or ``None`` on failure."""
        ...


def is_tls_target(spec: ProbeSpec) -> bool:
    """Whether ``spec`` is inspected: an ``https`` URL with TLS verification on."""
    return spec.verify_tls and urlsplit(spec.url).scheme.lower() == "https"


def certificate_expiry(certificate: PeerCertificate) -> datetime:
    """The ``notAfter`` of a decoded peer certificate as an aware UTC datetime.

    Raises ``ValueError`` when the field is missing or malformed.
    """
    not_after = certificate.get("notAfter")
    if not isinstance(not_after, str):
        msg = "the peer certificate has no notAfter field"
        raise ValueError(msg)
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=UTC)


def verifying_context() -> ssl.SSLContext:
    """A client context that requires a valid chain and a matching hostname.

    Built like the HTTP prober's verifying client (httpx's CA bundle, or ``SSL_CERT_FILE`` /
    ``SSL_CERT_DIR``), so the certificate an inspection accepts is the one a probe accepts.
    """
    context = httpx.create_ssl_context(verify=True)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


class TlsInspector:
    """Read leaf-certificate expiry dates with a verified, SNI-enabled TLS handshake."""

    def __init__(
        self,
        *,
        max_concurrent: int,
        context: ssl.SSLContext | None = None,
        open_connection: OpenConnection | None = None,
    ) -> None:
        # Built on first use: API and CLI services never inspect, so they never pay for it.
        self._context = context
        # None: `open_tls_connection`, looked up when used.
        self._open_connection = open_connection
        # Bounds the inspections in flight, like the prober's semaphore (§7.1).
        self._semaphore = asyncio.Semaphore(max_concurrent)

    async def inspect(self, spec: ProbeSpec) -> TlsObservation | None:
        """Inspect ``spec``'s certificate within ``spec.timeout_seconds`` (§7.3).

        Returns ``NOT_APPLICABLE`` for targets that are not inspected, an observation on
        success (or when verification refused the certificate as expired), and ``None``
        after logging ``tls.inspection_failed`` for any other failure.
        """
        if not is_tls_target(spec):
            return NOT_APPLICABLE
        parts = urlsplit(spec.url)
        host = parts.hostname or ""
        try:
            port = parts.port or HTTPS_DEFAULT_PORT
            async with self._semaphore, asyncio.timeout(spec.timeout_seconds):
                certificate = await self._peer_certificate(host, port)
            return TlsObservation(applicable=True, expires_at=certificate_expiry(certificate))
        except ssl.SSLCertVerificationError as exc:
            if exc.verify_code == CERT_HAS_EXPIRED:
                return TlsObservation(applicable=True, rejected_as_expired=True)
            _log_failure(host, exc)
        # `TimeoutError` (the deadline), `ssl.SSLError` and `socket.gaierror` are `OSError`s;
        # `ValueError` covers bad ports and certificate fields.
        except (OSError, ValueError) as exc:
            _log_failure(host, exc)
        except Exception as exc:  # noqa: BLE001 - the inspector's final fallback (§9.3), logged with its traceback
            _log_failure(host, exc, exc_info=True)
        return None

    async def _peer_certificate(self, host: str, port: int) -> PeerCertificate:
        """Handshake with ``host`` (SNI and hostname check) and return its decoded certificate."""
        if not host:
            msg = "the URL has no host"
            raise ValueError(msg)
        if self._context is None:
            self._context = verifying_context()
        open_connection = self._open_connection or open_tls_connection
        _, writer = await open_connection(host, port, ssl=self._context, server_hostname=host)
        try:
            ssl_object = writer.get_extra_info("ssl_object")
            certificate = ssl_object.getpeercert() if ssl_object is not None else None
        finally:
            # Only the handshake matters: close at once, without waiting for the peer.
            writer.close()
        if not certificate:
            msg = "the server presented no certificate"
            raise ValueError(msg)
        return certificate


def _log_failure(host: str, exc: BaseException, *, exc_info: bool = False) -> None:
    """Log a failed inspection with the host and error class only (never the full URL)."""
    log_event(
        logger,
        "tls.inspection_failed",
        level=logging.WARNING,
        exc_info=exc_info,
        host=host,
        error_class=type(exc).__name__,
    )
