"""Local integration tests for the standalone signed webhook HTTP engine."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
from typing import Iterator
import uuid

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import pytest

from app.services.http_delivery import engine
from app.services.http_delivery.engine import DeliveryResult, deliver_webhook
from app.services.http_delivery.signing import serialize_canonical_json, verify_webhook_signature
from app.services.http_delivery.ssrf import ResolvedAddress, ValidatedDestination

EVENT_ID = uuid.UUID("550e8400-e29b-41d4-a716-446655440000")
EVENT_TYPE = "payment.completed"
PAYLOAD = {"amount": 1500, "currency": "INR"}
SIGNING_SECRET = "whsec_engine_test_secret_value"


@contextmanager
def _http_server(
    *,
    status: int = 200,
    body: bytes = b"ok",
    headers: tuple[tuple[str, str], ...] = (),
    delay: float = 0,
    tls_context: ssl.SSLContext | None = None,
) -> Iterator[tuple[ThreadingHTTPServer, list[tuple[bytes, dict[str, str]]], threading.Event]]:
    requests: list[tuple[bytes, dict[str, str]]] = []
    disconnected = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body_bytes = self.rfile.read(length)
            requests.append((body_bytes, dict(self.headers.items())))
            if delay:
                time.sleep(delay)
            try:
                self.send_response(status)
                for name, value in headers:
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)
                    self.wfile.flush()
            except OSError:
                disconnected.set()
                return
            self.connection.settimeout(1)
            try:
                if self.connection.recv(1) == b"":
                    disconnected.set()
            except TimeoutError:
                pass
            except OSError:
                disconnected.set()
            self.close_connection = True

        def log_message(self, _format: str, *_args: object) -> None:
            pass

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        allow_reuse_address = True

        def handle_error(self, _request, _client_address) -> None:
            # Expected TLS rejection tests close during handshake; keep their
            # server-side traceback out of pytest output.
            pass

    server = Server(("127.0.0.1", 0), Handler)
    if tls_context is not None:
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, requests, disconnected
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _destination(port: int, *, scheme: str = "http") -> ValidatedDestination:
    return ValidatedDestination(
        url=f"{scheme}://hooks.engine.test:{port}/webhook?private=query-value",
        scheme=scheme,
        hostname="hooks.engine.test",
        port=port,
        addresses=(ResolvedAddress("127.0.0.1", socket.AF_INET, port),),
    )


def _settings(**overrides: object) -> SimpleNamespace:
    values: dict[str, object] = {
        "DELIVERY_HTTP_DEADLINE_SECONDS": 20.0,
        "DELIVERY_HTTP_CONNECT_TIMEOUT_SECONDS": 5.0,
        "DELIVERY_HTTP_READ_TIMEOUT_SECONDS": 10.0,
        "DELIVERY_HTTP_WRITE_TIMEOUT_SECONDS": 5.0,
        "DELIVERY_HTTP_POOL_TIMEOUT_SECONDS": 2.0,
        "DELIVERY_MAX_RESPONSE_BYTES": 65536,
        "DELIVERY_MAX_RESPONSE_HEADERS": 64,
        "DELIVERY_MAX_RESPONSE_HEADER_BYTES": 16384,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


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


def _tls_context(cert_path: Path, key_path: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=cert_path, keyfile=key_path)
    return context


def test_engine_import_does_not_load_sqlalchemy() -> None:
    backend_dir = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; import app.services.http_delivery; "
            "import app.services.http_delivery.engine; "
            "assert 'sqlalchemy' not in sys.modules",
        ],
        cwd=backend_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_success_sends_exact_signed_body_and_required_headers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(engine, "settings", _settings())
    with _http_server() as (server, requests, disconnected):
        destination = _destination(server.server_address[1])
        result = deliver_webhook(
            destination,
            signing_secret=SIGNING_SECRET,
            event_id=EVENT_ID,
            event_type=EVENT_TYPE,
            payload=PAYLOAD,
            timestamp=1733059200,
        )

    assert isinstance(result, DeliveryResult)
    assert result.outcome == "succeeded"
    assert result.response_status == 200
    assert len(requests) == 1
    body, headers = requests[0]
    expected_body = serialize_canonical_json(PAYLOAD)
    assert body == expected_body
    assert headers["Content-Type"] == "application/json; charset=utf-8"
    assert headers["X-RelayOps-Event-Id"] == str(EVENT_ID)
    assert headers["X-RelayOps-Event-Type"] == EVENT_TYPE
    assert headers["X-RelayOps-Timestamp"] == "1733059200"
    assert headers["X-RelayOps-Signature"].startswith("v1=")
    assert verify_webhook_signature(
        signing_secret=SIGNING_SECRET,
        signature_header=headers["X-RelayOps-Signature"],
        timestamp=headers["X-RelayOps-Timestamp"],
        event_id=headers["X-RelayOps-Event-Id"],
        event_type=headers["X-RelayOps-Event-Type"],
        body_bytes=body,
    )
    assert disconnected.wait(timeout=1)


@pytest.mark.parametrize(
    ("status", "outcome", "error_class"),
    [
        (200, "succeeded", None),
        (204, "succeeded", None),
        (301, "permanent_failure", "invalid_response"),
        (302, "permanent_failure", "invalid_response"),
        (400, "permanent_failure", "http_4xx"),
        (499, "permanent_failure", "http_4xx"),
        (408, "retryable_failure", None),
        (425, "retryable_failure", None),
        (429, "retryable_failure", None),
        (500, "retryable_failure", "http_5xx"),
        (503, "retryable_failure", "http_5xx"),
    ],
)
def test_http_status_classification(
    monkeypatch: pytest.MonkeyPatch,
    status: int,
    outcome: str,
    error_class: str | None,
) -> None:
    monkeypatch.setattr(engine, "settings", _settings())
    with _http_server(status=status) as (server, _requests, _closed):
        result = deliver_webhook(
            _destination(server.server_address[1]),
            signing_secret=SIGNING_SECRET,
            event_id=EVENT_ID,
            event_type=EVENT_TYPE,
            payload=PAYLOAD,
            timestamp=1733059200,
        )
    assert result.outcome == outcome
    assert result.error_class == error_class
    assert result.response_status == status


@pytest.mark.parametrize(
    "status",
    [408, 425, 429, 503],
)
def test_retry_after_delta_seconds_is_returned(
    monkeypatch: pytest.MonkeyPatch,
    status: int,
) -> None:
    monkeypatch.setattr(engine, "settings", _settings())
    with _http_server(status=status, headers=(("Retry-After", "12"),)) as (
        server,
        _requests,
        _closed,
    ):
        result = deliver_webhook(
            _destination(server.server_address[1]),
            signing_secret=SIGNING_SECRET,
            event_id=EVENT_ID,
            event_type=EVENT_TYPE,
            payload=PAYLOAD,
            timestamp=1733059200,
        )
    assert result.retry_after_seconds == 12


@pytest.mark.parametrize(
    ("exception", "outcome", "error_class"),
    [
        (httpx.ConnectTimeout("sensitive destination query=secret"), "retryable_failure", "timeout"),
        (httpx.ReadTimeout("sensitive destination query=secret"), "retryable_failure", "timeout"),
        (httpx.WriteTimeout("sensitive destination query=secret"), "retryable_failure", "timeout"),
        (httpx.PoolTimeout("sensitive destination query=secret"), "retryable_failure", "timeout"),
        (httpx.ConnectError("temporary network failure"), "retryable_failure", "connection_error"),
    ],
)
def test_transport_errors_return_safe_classifications(
    monkeypatch: pytest.MonkeyPatch,
    exception: Exception,
    outcome: str,
    error_class: str,
) -> None:
    monkeypatch.setattr(engine, "settings", _settings())

    class FakeStream:
        def __enter__(self):
            raise exception

        def __exit__(self, *_args) -> None:
            pass

    class FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *_args) -> None:
            pass

        def stream(self, *_args, **_kwargs):
            return FakeStream()

    monkeypatch.setattr(engine, "create_pinned_client", lambda *_args, **_kwargs: FakeClient())
    result = deliver_webhook(
        _destination(443),
        signing_secret=SIGNING_SECRET,
        event_id=EVENT_ID,
        event_type=EVENT_TYPE,
        payload=PAYLOAD,
        timestamp=1733059200,
    )
    assert result.outcome == outcome
    assert result.error_class == error_class
    assert "secret" not in repr(result)
    assert "private=query-value" not in repr(result)


def test_tls_certificate_verification_failure_is_permanent(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(engine, "settings", _settings())
    cert_path, key_path = _write_test_certificate(tmp_path, "hooks.engine.test")
    with _http_server(tls_context=_tls_context(cert_path, key_path)) as (
        server,
        _requests,
        _closed,
    ):
        result = deliver_webhook(
            _destination(server.server_address[1], scheme="https"),
            signing_secret=SIGNING_SECRET,
            event_id=EVENT_ID,
            event_type=EVENT_TYPE,
            payload=PAYLOAD,
            timestamp=1733059200,
        )
    assert result.outcome == "permanent_failure"
    assert result.error_class == "tls_error"


@pytest.mark.parametrize(
    ("overrides", "expected_class"),
    [
        ({"DELIVERY_MAX_RESPONSE_BYTES": 3}, "invalid_response"),
        ({"DELIVERY_MAX_RESPONSE_HEADERS": 3}, "invalid_response"),
        ({"DELIVERY_MAX_RESPONSE_HEADER_BYTES": 20}, "invalid_response"),
    ],
)
def test_response_limits_return_safe_failures_and_close(
    monkeypatch: pytest.MonkeyPatch,
    overrides: dict[str, object],
    expected_class: str,
) -> None:
    monkeypatch.setattr(engine, "settings", _settings(**overrides))
    with _http_server(
        body=b"this response body exceeds the configured test limit",
        headers=(("X-Metadata-One", "value"), ("X-Metadata-Two", "value")),
    ) as (server, _requests, disconnected):
        result = deliver_webhook(
            _destination(server.server_address[1]),
            signing_secret=SIGNING_SECRET,
            event_id=EVENT_ID,
            event_type=EVENT_TYPE,
            payload=PAYLOAD,
            timestamp=1733059200,
        )
    assert result.outcome == "permanent_failure"
    assert result.error_class == expected_class
    assert "response body" not in repr(result)
    assert disconnected.wait(timeout=1)


def test_overall_http_deadline_bounds_slow_response(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        engine,
        "settings",
        _settings(
            DELIVERY_HTTP_DEADLINE_SECONDS=0.15,
            DELIVERY_HTTP_CONNECT_TIMEOUT_SECONDS=1.0,
            DELIVERY_HTTP_READ_TIMEOUT_SECONDS=1.0,
            DELIVERY_HTTP_WRITE_TIMEOUT_SECONDS=1.0,
            DELIVERY_HTTP_POOL_TIMEOUT_SECONDS=1.0,
        ),
    )
    with _http_server(delay=0.5) as (server, _requests, _closed):
        started = time.monotonic()
        result = deliver_webhook(
            _destination(server.server_address[1]),
            signing_secret=SIGNING_SECRET,
            event_id=EVENT_ID,
            event_type=EVENT_TYPE,
            payload=PAYLOAD,
            timestamp=1733059200,
        )
        elapsed = time.monotonic() - started
    assert result.outcome == "retryable_failure"
    assert result.error_class == "timeout"
    assert elapsed < 0.35


def test_no_independent_dns_lookup_and_redirects_are_not_followed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(engine, "settings", _settings())
    with _http_server(status=302, headers=(("Location", "/followed"),)) as (
        server,
        requests,
        _closed,
    ):
        destination = _destination(server.server_address[1])

        def _unexpected_dns(*_args, **_kwargs):
            raise AssertionError("delivery engine attempted independent DNS resolution")

        monkeypatch.setattr(socket, "getaddrinfo", _unexpected_dns)
        result = deliver_webhook(
            destination,
            signing_secret=SIGNING_SECRET,
            event_id=EVENT_ID,
            event_type=EVENT_TYPE,
            payload=PAYLOAD,
            timestamp=1733059200,
        )
    assert result.response_status == 302
    assert result.outcome == "permanent_failure"
    assert len(requests) == 1
