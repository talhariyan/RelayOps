"""Controlled local integration tests for the pinned HTTPX transport."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import ssl
import threading
import time
from typing import Iterator

import httpcore
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import pytest

from app.services.http_delivery.ssrf import ResolvedAddress, ValidatedDestination
from app.services.http_delivery.transport import (
    PinnedHTTPTransport,
    _PinnedNetworkBackend,
    create_pinned_client,
)


@contextmanager
def _controlled_server(
    *,
    address: tuple[str, int] = ("127.0.0.1", 0),
    address_family: int = socket.AF_INET,
    tls_context: ssl.SSLContext | None = None,
) -> Iterator[tuple[ThreadingHTTPServer, list[tuple[str, str]], threading.Event]]:
    observations: list[tuple[str, str]] = []
    peer_closed = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:  # noqa: N802
            observations.append((self.path, self.headers.get("Host", "")))
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/followed")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
            self.connection.settimeout(1)
            try:
                if self.connection.recv(1) == b"":
                    peer_closed.set()
            except TimeoutError:
                pass

        def log_message(self, _format: str, *_args: object) -> None:
            pass

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    Server.address_family = address_family

    server = Server(address, Handler)
    if tls_context is not None:
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, observations, peer_closed
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _destination(
    host: str,
    port: int,
    *,
    scheme: str = "http",
    addresses: tuple[ResolvedAddress, ...] | None = None,
) -> ValidatedDestination:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    ip = "::1" if family == socket.AF_INET6 else "127.0.0.1"
    return ValidatedDestination(
        url=f"{scheme}://{host}:{port}/events",
        scheme=scheme,
        hostname=host,
        port=port,
        addresses=addresses or (ResolvedAddress(ip=ip, family=family, port=port),),
    )


def _write_test_certificate(directory: Path, hostname: str) -> tuple[Path, Path]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "server.pem"
    key_path = directory / "server-key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _server_tls_context(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=cert_path, keyfile=key_path)
    return context


def test_pinned_ipv4_success_host_header_no_dns_and_cleanup(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _controlled_server() as (server, observations, peer_closed):
        destination = _destination("hooks.test", server.server_address[1])

        def _unexpected_dns(*_args, **_kwargs):
            raise AssertionError("transport attempted DNS resolution")

        monkeypatch.setattr(socket, "getaddrinfo", _unexpected_dns)
        with create_pinned_client(destination) as client:
            response = client.get(destination.url)
            assert response.status_code == 200
            assert response.read() == b"ok"

        assert observations == [
            ("/events", f"hooks.test:{server.server_address[1]}")
        ]
        assert peer_closed.wait(timeout=1)


def test_pinned_ipv6_success_when_loopback_is_available() -> None:
    try:
        server_context = _controlled_server(
            address=("::1", 0),
            address_family=socket.AF_INET6,
        )
        with server_context as (server, observations, _peer_closed):
            destination = ValidatedDestination(
                url=f"http://hooks6.test:{server.server_address[1]}/events",
                scheme="http",
                hostname="hooks6.test",
                port=server.server_address[1],
                addresses=(
                    ResolvedAddress(
                        ip="::1", family=socket.AF_INET6, port=server.server_address[1]
                    ),
                ),
            )
            with create_pinned_client(destination) as client:
                response = client.get(destination.url)
                assert response.status_code == 200
                response.read()
            assert observations[0][1] == f"hooks6.test:{server.server_address[1]}"
    except OSError as exc:
        pytest.skip(f"IPv6 loopback is unavailable: {exc}")


def test_tls_preserves_canonical_sni_host_and_verifies_certificate(tmp_path: Path) -> None:
    cert_path, key_path = _write_test_certificate(tmp_path, "hooks.test")
    server_context = _server_tls_context(cert_path, key_path)
    observed_sni: list[str | None] = []
    server_context.set_servername_callback(
        lambda _socket, server_name, _context: observed_sni.append(server_name)
    )
    with _controlled_server(tls_context=server_context) as (server, observations, _closed):
        destination = _destination(
            "hooks.test", server.server_address[1], scheme="https"
        )
        with create_pinned_client(destination, verify=str(cert_path)) as client:
            response = client.get(
                destination.url,
                extensions={"sni_hostname": "attacker.test"},
            )
            assert response.status_code == 200
            assert response.read() == b"ok"
        assert observed_sni == ["hooks.test"]
        assert observations[0][1] == f"hooks.test:{server.server_address[1]}"


def test_tls_hostname_certificate_mismatch_is_rejected(tmp_path: Path) -> None:
    cert_path, key_path = _write_test_certificate(tmp_path, "other.test")
    with _controlled_server(tls_context=_server_tls_context(cert_path, key_path)) as (
        server,
        _observations,
        _closed,
    ):
        destination = _destination(
            "hooks.test", server.server_address[1], scheme="https"
        )
        with create_pinned_client(destination, verify=str(cert_path)) as client:
            with pytest.raises(httpx.ConnectError):
                client.get(destination.url)


def test_tls_certificate_from_untrusted_ca_is_rejected(tmp_path: Path) -> None:
    cert_path, key_path = _write_test_certificate(tmp_path, "hooks.test")
    with _controlled_server(tls_context=_server_tls_context(cert_path, key_path)) as (
        server,
        _observations,
        _closed,
    ):
        destination = _destination(
            "hooks.test", server.server_address[1], scheme="https"
        )
        # Use the system trust store, which does not contain this test's
        # self-signed CA certificate.
        with create_pinned_client(destination, verify=True) as client:
            with pytest.raises(httpx.ConnectError):
                client.get(destination.url)


def test_tls_verification_cannot_be_disabled() -> None:
    destination = _destination("hooks.test", 443, scheme="https")
    with pytest.raises(ValueError, match="cannot be disabled"):
        PinnedHTTPTransport(destination, verify=False)
    unverified_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    unverified_context.check_hostname = False
    unverified_context.verify_mode = ssl.CERT_NONE
    with pytest.raises(ValueError, match="certificate and hostname verification"):
        PinnedHTTPTransport(destination, verify=unverified_context)


def test_redirect_is_returned_without_following() -> None:
    with _controlled_server() as (server, observations, _closed):
        destination = _destination("hooks.test", server.server_address[1])
        with create_pinned_client(destination) as client:
            response = client.get(destination.url.replace("/events", "/redirect"))
            assert response.status_code == 302
            assert response.headers["location"] == "/followed"
        assert [path for path, _host in observations] == ["/redirect"]


def test_proxy_environment_is_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:1")
    with _controlled_server() as (server, _observations, _closed):
        destination = _destination("hooks.test", server.server_address[1])
        with create_pinned_client(destination) as client:
            assert client.get(destination.url).status_code == 200


def test_peer_ip_mismatch_closes_socket_and_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    destination = _destination("hooks.test", 443)

    class UnexpectedPeerSocket:
        closed = False

        def settimeout(self, _timeout) -> None:
            pass

        def setsockopt(self, *_args) -> None:
            pass

        def connect(self, _target) -> None:
            pass

        def getpeername(self):
            return ("198.51.100.42", 443)

        def close(self) -> None:
            self.closed = True

    fake_socket = UnexpectedPeerSocket()
    monkeypatch.setattr(socket, "socket", lambda *_args: fake_socket)
    backend = _PinnedNetworkBackend(destination)
    with pytest.raises(httpcore.ConnectError, match="peer did not match"):
        backend.connect_tcp(destination.hostname, destination.port, timeout=1)
    assert fake_socket.closed


def test_multiple_validated_addresses_are_tried_only_in_pinned_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    destination = _destination(
        "hooks.test",
        443,
        addresses=(
            ResolvedAddress("192.0.2.10", socket.AF_INET, 443),
            ResolvedAddress("198.51.100.20", socket.AF_INET, 443),
        ),
    )
    attempted: list[str] = []
    sockets = []

    class FakeSocket:
        def __init__(self) -> None:
            self.target = None
            self.closed = False

        def settimeout(self, _timeout) -> None:
            pass

        def setsockopt(self, *_args) -> None:
            pass

        def connect(self, target) -> None:
            self.target = target
            attempted.append(target[0])
            if target[0] == "192.0.2.10":
                raise ConnectionRefusedError

        def getpeername(self):
            return self.target

        def close(self) -> None:
            self.closed = True

    def _new_socket(*_args):
        result = FakeSocket()
        sockets.append(result)
        return result

    monkeypatch.setattr(socket, "socket", _new_socket)
    stream = _PinnedNetworkBackend(destination).connect_tcp(
        destination.hostname,
        destination.port,
        timeout=1,
    )
    assert attempted == ["192.0.2.10", "198.51.100.20"]
    assert sockets[0].closed
    stream.close()
    assert sockets[1].closed


def test_transport_rejects_request_for_another_origin() -> None:
    destination = _destination("hooks.test", 80)
    transport = PinnedHTTPTransport(destination)
    request = httpx.Request("GET", "http://other.test/")
    try:
        with pytest.raises(Exception, match="does not match validated destination"):
            transport.handle_request(request)
    finally:
        transport.close()
