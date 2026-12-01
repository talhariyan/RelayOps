import socket
import threading
import time

import pytest

from app.services.http_delivery import ssrf
from app.services.http_delivery.ssrf import (
    ResolvedAddress,
    SSRFValidationError,
    ValidatedDestination,
    resolve_and_validate_destination,
)


def _fake_resolver(entries: list[tuple[int, str]]):
    def _resolve(_host: str, port: int):
        out = []
        for family, ip in entries:
            if family == socket.AF_INET6:
                out.append((family, socket.SOCK_STREAM, 6, "", (ip, port, 0, 0)))
            else:
                out.append((family, socket.SOCK_STREAM, 6, "", (ip, port)))
        return out

    return _resolve


def test_public_ipv4_and_ipv6_resolution_returns_immutable_addresses() -> None:
    """Public IPv4 and IPv6 answers are accepted and returned as immutable pinned targets."""
    result = resolve_and_validate_destination(
        "https://hooks.example.com/events?token=secret_query",
        allow_insecure_http=False,
        allow_custom_ports=False,
        allowed_ports=[443],
        resolver=_fake_resolver(
            [
                (socket.AF_INET, "93.184.216.34"),
                (socket.AF_INET6, "2606:2800:220:1:248:1893:25c8:1946"),
                (socket.AF_INET, "93.184.216.34"),  # duplicate deduplicated
            ]
        ),
    )
    assert isinstance(result, ValidatedDestination)
    assert result.scheme == "https"
    assert result.hostname == "hooks.example.com"
    assert result.port == 443
    assert result.addresses == (
        ResolvedAddress(ip="93.184.216.34", family=socket.AF_INET, port=443),
        ResolvedAddress(
            ip="2606:2800:220:1:248:1893:25c8:1946",
            family=socket.AF_INET6,
            port=443,
        ),
    )
    with pytest.raises(AttributeError):
        result.port = 80  # type: ignore[misc]


@pytest.mark.parametrize(
    ("family", "prohibited_ip"),
    [
        (socket.AF_INET, "127.0.0.1"),
        (socket.AF_INET, "10.0.0.1"),
        (socket.AF_INET, "172.16.0.1"),
        (socket.AF_INET, "192.168.1.1"),
        (socket.AF_INET, "169.254.169.254"),  # AWS/GCP/Azure metadata
        (socket.AF_INET, "100.64.0.1"),  # CGNAT non-global
        (socket.AF_INET, "224.0.0.1"),  # multicast
        (socket.AF_INET, "240.0.0.1"),  # reserved
        (socket.AF_INET, "0.0.0.0"),  # unspecified
        (socket.AF_INET6, "::1"),  # IPv6 loopback
        (socket.AF_INET6, "fc00::1"),  # IPv6 unique local
        (socket.AF_INET6, "fe80::1"),  # IPv6 link-local
        (socket.AF_INET6, "ff02::1"),  # IPv6 multicast
        (socket.AF_INET6, "::"),  # IPv6 unspecified
        (socket.AF_INET6, "fd00:ec2::254"),  # AWS IPv6 metadata
        (socket.AF_INET6, "::ffff:127.0.0.1"),  # IPv4-mapped IPv6 loopback
        (socket.AF_INET6, "::ffff:169.254.169.254"),  # IPv4-mapped IPv6 metadata
        (socket.AF_INET6, "fe80::1%eth0"),  # IPv6 zone identifier
    ],
)
def test_prohibited_ips_and_mixed_answers_rejected_without_leaking_ip(
    family: int,
    prohibited_ip: str,
) -> None:
    """Reject any prohibited IP (including mixed public+private DNS answers) cleanly."""
    with pytest.raises(SSRFValidationError) as exc_info:
        resolve_and_validate_destination(
            "https://hooks.example.com/webhook?secret=abc",
            allow_insecure_http=False,
            allow_custom_ports=False,
            allowed_ports=[443],
            resolver=_fake_resolver(
                [
                    (socket.AF_INET, "93.184.216.34"),  # public first
                    (family, prohibited_ip),  # prohibited second
                ]
            ),
        )
    assert exc_info.value.error_class == "configuration_error"
    assert exc_info.value.retryable is False
    assert prohibited_ip not in str(exc_info.value)
    assert "secret=abc" not in str(exc_info.value)


def test_ip_literal_destinations() -> None:
    """Public IP literals succeed; prohibited IP literals and zone IDs fail."""
    ok = resolve_and_validate_destination(
        "https://93.184.216.34/webhook",
        allow_insecure_http=False,
        allow_custom_ports=False,
        allowed_ports=[443],
    )
    assert ok.addresses == (ResolvedAddress(ip="93.184.216.34", family=socket.AF_INET, port=443),)

    for bad_ip_url in (
        "https://127.0.0.1/webhook",
        "https://[::1]/webhook",
        "https://[fe80::1%25eth0]/webhook",
        "https://[::ffff:10.0.0.1]/webhook",
    ):
        with pytest.raises(SSRFValidationError) as exc_info:
            resolve_and_validate_destination(
                bad_ip_url,
                allow_insecure_http=False,
                allow_custom_ports=False,
                allowed_ports=[443],
            )
        assert exc_info.value.error_class == "configuration_error"
        assert exc_info.value.retryable is False


def test_dns_error_classifications() -> None:
    """Distinguish EAI_AGAIN, EAI_NONAME, timeout, and empty DNS answers."""
    def _raise_eai_again(_host: str, _port: int):
        raise socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")

    with pytest.raises(SSRFValidationError) as again_exc:
        resolve_and_validate_destination(
            "https://hooks.example.com/webhook",
            allow_insecure_http=False,
            allow_custom_ports=False,
            allowed_ports=[443],
            resolver=_raise_eai_again,
        )
    assert again_exc.value.error_class == "dns_error"
    assert again_exc.value.retryable is True

    def _raise_eai_noname(_host: str, _port: int):
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

    with pytest.raises(SSRFValidationError) as noname_exc:
        resolve_and_validate_destination(
            "https://nonexistent.example.com/webhook",
            allow_insecure_http=False,
            allow_custom_ports=False,
            allowed_ports=[443],
            resolver=_raise_eai_noname,
        )
    assert noname_exc.value.error_class == "configuration_error"
    assert noname_exc.value.retryable is False

    def _raise_timeout(_host: str, _port: int):
        raise TimeoutError("DNS timed out")

    with pytest.raises(SSRFValidationError) as timeout_exc:
        resolve_and_validate_destination(
            "https://slow-dns.example.com/webhook",
            allow_insecure_http=False,
            allow_custom_ports=False,
            allowed_ports=[443],
            resolver=_raise_timeout,
        )
    assert timeout_exc.value.error_class == "timeout"
    assert timeout_exc.value.retryable is True

    with pytest.raises(SSRFValidationError) as empty_exc:
        resolve_and_validate_destination(
            "https://empty.example.com/webhook",
            allow_insecure_http=False,
            allow_custom_ports=False,
            allowed_ports=[443],
            resolver=lambda _h, _p: [],
        )
    assert empty_exc.value.error_class == "configuration_error"
    assert empty_exc.value.retryable is False


def test_bounded_dns_resolution_enforces_timeout_without_thread_leak(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Hanging getaddrinfo times out cleanly with error_class=timeout and releases slot."""
    release_event = threading.Event()
    started_event = threading.Event()

    def _hanging_getaddrinfo(*_args, **_kwargs):
        started_event.set()
        release_event.wait(timeout=2.0)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", _hanging_getaddrinfo)

    with pytest.raises(SSRFValidationError) as exc_info:
        resolve_and_validate_destination(
            "https://hung-dns.example.com/webhook",
            allow_insecure_http=False,
            allow_custom_ports=False,
            allowed_ports=[443],
            dns_timeout_seconds=0.05,
        )
    assert started_event.is_set()
    assert exc_info.value.error_class == "timeout"
    assert exc_info.value.retryable is True

    # Release hung lookup and confirm pool/semaphore recovers cleanly.
    release_event.set()
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, **_kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )
    ok = resolve_and_validate_destination(
        "https://recovered-dns.example.com/webhook",
        allow_insecure_http=False,
        allow_custom_ports=False,
        allowed_ports=[443],
        dns_timeout_seconds=0.5,
    )
    assert ok.addresses == (ResolvedAddress(ip="93.184.216.34", family=socket.AF_INET, port=443),)
    recovery_deadline = time.monotonic() + 1.0
    while (
        ssrf._DNS_SEMAPHORE._value < ssrf.MAX_DNS_WORKERS
        and time.monotonic() < recovery_deadline
    ):
        time.sleep(0.005)
    assert ssrf._DNS_SEMAPHORE._value == ssrf.MAX_DNS_WORKERS


def test_bounded_dns_uses_one_deadline_for_capacity_and_lookup_waits(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Capacity waiting consumes the same deadline as the resolver wait."""
    semaphore = threading.BoundedSemaphore(ssrf.MAX_DNS_WORKERS)
    for _ in range(ssrf.MAX_DNS_WORKERS):
        assert semaphore.acquire(blocking=False)
    monkeypatch.setattr(ssrf, "_DNS_SEMAPHORE", semaphore)

    lookup_release = threading.Event()
    lookup_started = threading.Event()
    lookup_finished = threading.Event()

    def _blocked_getaddrinfo(*_args, **_kwargs):
        lookup_started.set()
        lookup_release.wait(timeout=1)
        lookup_finished.set()
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", _blocked_getaddrinfo)

    def _release_capacity() -> None:
        time.sleep(0.08)
        semaphore.release()

    releaser = threading.Thread(target=_release_capacity)
    releaser.start()
    started_at = time.monotonic()
    try:
        with pytest.raises(TimeoutError):
            ssrf._bounded_getaddrinfo("hooks.example.com", 443, timeout_seconds=0.12)
        elapsed = time.monotonic() - started_at
        assert lookup_started.is_set()
        assert elapsed < 0.19  # not 0.08 seconds of acquire plus another 0.12 wait
    finally:
        lookup_release.set()
        releaser.join(timeout=1)
        assert lookup_finished.wait(timeout=1)
        # Three permits remain held by this test; the submitted future's callback
        # releases the fourth after the resolver exits.
        for _ in range(ssrf.MAX_DNS_WORKERS - 1):
            semaphore.release()
    assert semaphore._value == ssrf.MAX_DNS_WORKERS


def test_bounded_dns_pool_is_reinitialized_after_fork(monkeypatch: pytest.MonkeyPatch) -> None:
    """The child hook replaces inherited executor and semaphore state."""
    inherited_executor = ssrf._DNS_EXECUTOR
    inherited_semaphore = ssrf._DNS_SEMAPHORE
    ssrf._reset_dns_executor_after_fork()
    assert ssrf._DNS_EXECUTOR is not inherited_executor
    assert ssrf._DNS_SEMAPHORE is not inherited_semaphore
    assert ssrf._DNS_SEMAPHORE._value == ssrf.MAX_DNS_WORKERS

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda _host, port, **_kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )
    result = ssrf._bounded_getaddrinfo("hooks.example.com", 443, timeout_seconds=1)
    assert result[0][4] == ("93.184.216.34", 443)


@pytest.mark.parametrize(
    "bad_record",
    [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34",)),  # truncated IPv4
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 8443)),  # wrong port
        (socket.AF_INET, socket.SOCK_STREAM, 6, ""),  # getaddrinfo record too few fields
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443), "extra"),  # too many
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 443)),  # family mismatch
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443, 0, 0)),  # family mismatch
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 443)),  # truncated IPv6
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 443, -1, 0)),  # negative flowinfo
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 443, 0, 1)),  # nonzero scope_id
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 8443, 0, 0)),  # wrong IPv6 port
    ],
)
def test_malformed_sockaddr_records_rejected(bad_record: tuple) -> None:
    """Truncated sockaddr tuples, wrong ports, invalid IPv6 fields, and nonzero scope IDs fail."""
    with pytest.raises(SSRFValidationError) as exc_info:
        resolve_and_validate_destination(
            "https://hooks.example.com/webhook",
            allow_insecure_http=False,
            allow_custom_ports=False,
            allowed_ports=[443],
            resolver=lambda _h, _p: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
                bad_record,
            ],
        )
    assert exc_info.value.error_class == "configuration_error"
    assert exc_info.value.retryable is False


def test_idn_canonicalization_and_hostname_validation() -> None:
    """Valid IDNs and trailing dots canonicalize to ASCII; invalid labels/numeric hosts fail."""
    seen_hosts: list[str] = []

    def _recording_resolver(host: str, port: int):
        seen_hosts.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    idn_result = resolve_and_validate_destination(
        "https://Bücher.example.com./webhook",
        allow_insecure_http=False,
        allow_custom_ports=False,
        allowed_ports=[443],
        resolver=_recording_resolver,
    )
    assert idn_result.hostname == "xn--bcher-kva.example.com"
    assert seen_hosts == ["xn--bcher-kva.example.com"]

    for bad_host_url in (
        "https://.example.com/webhook",
        "https://example..com/webhook",
        "https://example.com../webhook",
        "https://-bad.example.com/webhook",
        "https://bad-.example.com/webhook",
        f"https://{'a' * 64}.example.com/webhook",
        "https://127.1/webhook",
        "https://0x7f000001/webhook",
        "https://2130706433/webhook",
        "https://example.123/webhook",
        "https://\ud800.example.com/webhook",
    ):
        with pytest.raises(SSRFValidationError) as exc_info:
            resolve_and_validate_destination(
                bad_host_url,
                allow_insecure_http=False,
                allow_custom_ports=False,
                allowed_ports=[443],
                resolver=_recording_resolver,
            )
        assert exc_info.value.error_class == "configuration_error"
        assert exc_info.value.retryable is False


def test_scheme_and_port_policy_enforcement() -> None:
    """Enforce HTTPS-only and port-443 defaults unless explicitly configured."""
    public_resolver = _fake_resolver([(socket.AF_INET, "93.184.216.34")])

    with pytest.raises(SSRFValidationError) as exc:
        resolve_and_validate_destination(
            "http://hooks.example.com/webhook",
            allow_insecure_http=False,
            allow_custom_ports=True,
            allowed_ports=[80, 443],
            resolver=public_resolver,
        )
    assert exc.value.error_class == "configuration_error"

    with pytest.raises(SSRFValidationError) as exc:
        resolve_and_validate_destination(
            "https://hooks.example.com:8443/webhook",
            allow_insecure_http=False,
            allow_custom_ports=False,
            allowed_ports=[443, 8443],
            resolver=public_resolver,
        )
    assert exc.value.error_class == "configuration_error"

    ok_custom = resolve_and_validate_destination(
        "https://hooks.example.com:8443/webhook",
        allow_insecure_http=False,
        allow_custom_ports=True,
        allowed_ports=[443, 8443],
        resolver=public_resolver,
    )
    assert ok_custom.port == 8443

    with pytest.raises(SSRFValidationError):
        resolve_and_validate_destination(
            "https://hooks.example.com:9443/webhook",
            allow_insecure_http=False,
            allow_custom_ports=True,
            allowed_ports=[443, 8443],
            resolver=public_resolver,
        )


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "not-a-url",
        "ftp://hooks.example.com/webhook",
        "https://user:pass@hooks.example.com/webhook",
        "https://user@hooks.example.com/webhook",
        "https://hooks.example.com/webhook#frag",
        "https://hooks.example.com/webhook#",
        "https://localhost/webhook",
        "https://sub.localhost/webhook",
        "https://svc.internal/webhook",
        "https://printer.local/webhook",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://hooks.example.com:99999/webhook",
        "https://hooks.example.com:/webhook",
        "https://hooks.example.com:abc/webhook",
        "https://[::1/webhook",
        "https://[::1]extra/webhook",
        "https://hooks.example.com\\@evil.com/webhook",
        "https://hooks.example.com/bad\npath",
    ],
)
def test_reject_malformed_credentials_fragments_and_prohibited_hosts(bad_url: str) -> None:
    """Malformed URLs, authority errors, credentials, fragments, and internal hosts raise SSRFValidationError."""
    with pytest.raises(SSRFValidationError) as exc_info:
        resolve_and_validate_destination(
            bad_url,
            allow_insecure_http=False,
            allow_custom_ports=False,
            allowed_ports=[443],
            resolver=_fake_resolver([(socket.AF_INET, "93.184.216.34")]),
        )
    assert exc_info.value.error_class == "configuration_error"
    assert exc_info.value.retryable is False
