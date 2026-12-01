"""HTTPX transport pinned to addresses validated by the delivery SSRF layer."""

from __future__ import annotations

from collections.abc import Iterable
from contextlib import contextmanager
import ipaddress
import itertools
import socket
import ssl
import threading
import time
from typing import Any, Iterator

import httpcore
import httpx

from app.services.http_delivery.ssrf import ValidatedDestination


class PinnedTransportError(RuntimeError):
    """Raised when a request does not match its validated destination."""


class _PinnedNetworkStream(httpcore.NetworkStream):
    """Small socket stream implementing HTTPcore's synchronous stream contract."""

    def __init__(self, sock: socket.socket, deadline_monotonic: float | None = None) -> None:
        self._sock = sock
        self._deadline_monotonic = deadline_monotonic

    def _bounded_timeout(
        self,
        timeout: float | None,
        timeout_exception: type[httpcore.TimeoutException],
        operation: str,
    ) -> float | None:
        if self._deadline_monotonic is None:
            return timeout
        remaining = self._deadline_monotonic - time.monotonic()
        if remaining <= 0:
            raise timeout_exception(f"Pinned destination {operation} exceeded deadline")
        return remaining if timeout is None else min(timeout, remaining)

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        try:
            self._sock.settimeout(
                self._bounded_timeout(timeout, httpcore.ReadTimeout, "read")
            )
            return self._sock.recv(max_bytes)
        except socket.timeout as exc:
            raise httpcore.ReadTimeout("Pinned destination read timed out") from exc
        except OSError as exc:
            raise httpcore.ReadError("Pinned destination read failed") from exc

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        try:
            view = memoryview(buffer)
            while view:
                self._sock.settimeout(
                    self._bounded_timeout(timeout, httpcore.WriteTimeout, "write")
                )
                written = self._sock.send(view)
                if written <= 0:
                    raise OSError("socket closed during write")
                view = view[written:]
        except socket.timeout as exc:
            raise httpcore.WriteTimeout("Pinned destination write timed out") from exc
        except OSError as exc:
            raise httpcore.WriteError("Pinned destination write failed") from exc

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> _PinnedNetworkStream:
        try:
            self._sock.settimeout(
                self._bounded_timeout(timeout, httpcore.ConnectTimeout, "TLS handshake")
            )
            tls_socket = ssl_context.wrap_socket(
                self._sock,
                server_hostname=server_hostname,
            )
        except socket.timeout as exc:
            self.close()
            raise httpcore.ConnectTimeout("Pinned destination TLS handshake timed out") from exc
        except (OSError, ssl.SSLError) as exc:
            self.close()
            # Avoid exposing socket, certificate, or destination details.
            raise httpcore.ConnectError("Pinned destination TLS verification failed") from exc
        return _PinnedNetworkStream(tls_socket, self._deadline_monotonic)

    def get_extra_info(self, info: str) -> Any:
        if info == "ssl_object" and isinstance(self._sock, ssl.SSLSocket):
            return self._sock
        if info == "client_addr":
            return self._sock.getsockname()
        if info == "server_addr":
            return self._sock.getpeername()
        if info == "socket":
            return self._sock
        return None


class _PinnedNetworkBackend(httpcore.NetworkBackend):
    """Connect only to the validated numeric addresses for one HTTP origin."""

    def __init__(
        self,
        destination: ValidatedDestination,
        deadline_monotonic: float | None = None,
    ) -> None:
        self._destination = destination
        self._deadline_monotonic = deadline_monotonic
        self._lock = threading.Lock()
        self._address_order = itertools.count()

    def _ordered_addresses(self) -> tuple[Any, ...]:
        addresses = self._destination.addresses
        with self._lock:
            start = next(self._address_order) % len(addresses)
        return addresses[start:] + addresses[:start]

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> _PinnedNetworkStream:
        destination = self._destination
        if host.lower() != destination.hostname.lower() or port != destination.port:
            raise httpcore.ConnectError("Request origin does not match pinned destination")

        addresses = self._ordered_addresses()
        start = time.monotonic()
        deadline = self._deadline_monotonic
        if timeout is not None:
            timeout_deadline = start + timeout
            deadline = timeout_deadline if deadline is None else min(deadline, timeout_deadline)
        last_error: httpcore.NetworkError | None = None
        options = tuple(socket_options or ())
        for address in addresses:
            remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
            if remaining is not None and remaining <= 0:
                raise httpcore.ConnectTimeout("Pinned destination connection timed out")

            sock: socket.socket | None = None
            try:
                sock = socket.socket(address.family, socket.SOCK_STREAM)
                sock.settimeout(remaining)
                for option in options:
                    sock.setsockopt(*option)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

                if local_address is not None:
                    local_ip = ipaddress.ip_address(local_address)
                    if local_ip.version != (4 if address.family == socket.AF_INET else 6):
                        raise httpcore.ConnectError("Local address family does not match pinned address")
                    bind_address = (
                        (local_address, 0)
                        if address.family == socket.AF_INET
                        else (local_address, 0, 0, 0)
                    )
                    sock.bind(bind_address)

                target = (
                    (address.ip, address.port)
                    if address.family == socket.AF_INET
                    else (address.ip, address.port, 0, 0)
                )
                sock.connect(target)
                peer = sock.getpeername()
                try:
                    peer_ip = ipaddress.ip_address(peer[0])
                    expected_ip = ipaddress.ip_address(address.ip)
                except (IndexError, TypeError, ValueError) as exc:
                    sock.close()
                    raise httpcore.ConnectError(
                        "Connected peer did not match pinned address"
                    ) from exc
                if peer_ip != expected_ip or peer[1] != address.port:
                    sock.close()
                    raise httpcore.ConnectError("Connected peer did not match pinned address")
                return _PinnedNetworkStream(sock, deadline)
            except httpcore.ConnectError:
                if sock is not None:
                    sock.close()
                raise
            except socket.timeout:
                if sock is not None:
                    sock.close()
                last_error = httpcore.ConnectTimeout("Pinned destination connection timed out")
            except OSError:
                if sock is not None:
                    sock.close()
                last_error = httpcore.ConnectError("Pinned destination connection failed")

        if last_error is not None:
            raise last_error
        raise httpcore.ConnectError("No pinned destination addresses are available")

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> _PinnedNetworkStream:
        raise httpcore.ConnectError("Unix sockets are not supported for webhook destinations")


@contextmanager
def _map_httpcore_exceptions() -> Iterator[None]:
    exception_map: tuple[tuple[type[Exception], type[httpx.HTTPError]], ...] = (
        (httpcore.ConnectTimeout, httpx.ConnectTimeout),
        (httpcore.ReadTimeout, httpx.ReadTimeout),
        (httpcore.WriteTimeout, httpx.WriteTimeout),
        (httpcore.PoolTimeout, httpx.PoolTimeout),
        (httpcore.TimeoutException, httpx.TimeoutException),
        (httpcore.ConnectError, httpx.ConnectError),
        (httpcore.ReadError, httpx.ReadError),
        (httpcore.WriteError, httpx.WriteError),
        (httpcore.NetworkError, httpx.NetworkError),
        (httpcore.LocalProtocolError, httpx.LocalProtocolError),
        (httpcore.RemoteProtocolError, httpx.RemoteProtocolError),
        (httpcore.ProtocolError, httpx.ProtocolError),
        (httpcore.UnsupportedProtocol, httpx.UnsupportedProtocol),
    )
    try:
        yield
    except Exception as exc:
        for source_type, target_type in exception_map:
            if isinstance(exc, source_type):
                raise target_type(str(exc)) from exc
        raise


class _HTTPcoreResponseStream(httpx.SyncByteStream):
    def __init__(self, stream: Iterable[bytes]) -> None:
        self._stream = stream

    def __iter__(self) -> Iterator[bytes]:
        with _map_httpcore_exceptions():
            yield from self._stream

    def close(self) -> None:
        close = getattr(self._stream, "close", None)
        if close is not None:
            close()


class PinnedHTTPTransport(httpx.BaseTransport):
    """Synchronous HTTPX transport pinned to a validated destination's IP set."""

    def __init__(
        self,
        destination: ValidatedDestination,
        *,
        verify: bool | str | ssl.SSLContext = True,
        max_connections: int = 1,
        deadline_monotonic: float | None = None,
    ) -> None:
        if verify is False:
            raise ValueError("TLS certificate verification cannot be disabled")
        if isinstance(verify, ssl.SSLContext):
            ssl_context = verify
        elif isinstance(verify, str):
            ssl_context = ssl.create_default_context(cafile=verify)
        else:
            ssl_context = ssl.create_default_context()
        if (
            ssl_context.verify_mode != ssl.CERT_REQUIRED
            or not ssl_context.check_hostname
        ):
            raise ValueError("TLS certificate and hostname verification are required")
        if not destination.addresses:
            raise ValueError("Validated destination must include at least one address")
        for address in destination.addresses:
            try:
                parsed_address = ipaddress.ip_address(address.ip)
            except ValueError as exc:
                raise ValueError("Validated destination contains an invalid numeric address") from exc
            expected_family = socket.AF_INET if parsed_address.version == 4 else socket.AF_INET6
            if address.family != expected_family or address.port != destination.port:
                raise ValueError("Validated destination address metadata is inconsistent")

        self._destination = destination
        self._pool = httpcore.ConnectionPool(
            ssl_context=ssl_context,
            max_connections=max_connections,
            max_keepalive_connections=max_connections,
            http1=True,
            http2=False,
            retries=0,
            network_backend=_PinnedNetworkBackend(destination, deadline_monotonic),
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        destination = self._destination
        expected_default_port = 443 if destination.scheme == "https" else 80
        if (
            request.url.scheme != destination.scheme
            or request.url.host.lower() != destination.hostname.lower()
            or request.url.port != destination.port
            or request.url.username
            or request.url.password
        ):
            raise PinnedTransportError("Request URL does not match validated destination")

        host = destination.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        authority = host if destination.port == expected_default_port else f"{host}:{destination.port}"
        # Overwrite caller-supplied Host values so HTTP semantics use the same
        # canonical name that HTTPcore will use for SNI and cert verification.
        request.headers["Host"] = authority
        if destination.scheme == "https":
            # HTTPcore otherwise derives SNI from the URL origin. Set it
            # explicitly so caller-provided request extensions cannot change it.
            request.extensions["sni_hostname"] = destination.hostname

        core_request = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        with _map_httpcore_exceptions():
            response = self._pool.handle_request(core_request)
        return httpx.Response(
            status_code=response.status,
            headers=response.headers,
            stream=_HTTPcoreResponseStream(response.stream),
            extensions=response.extensions,
        )

    def close(self) -> None:
        self._pool.close()


def create_pinned_client(
    destination: ValidatedDestination,
    *,
    verify: bool | str | ssl.SSLContext = True,
    timeout: httpx.Timeout | float = 5.0,
    deadline_monotonic: float | None = None,
) -> httpx.Client:
    """Create a single-destination client with no proxy inheritance or redirects."""
    transport = PinnedHTTPTransport(
        destination,
        verify=verify,
        deadline_monotonic=deadline_monotonic,
    )
    return httpx.Client(
        transport=transport,
        trust_env=False,
        follow_redirects=False,
        timeout=timeout,
    )
