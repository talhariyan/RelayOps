"""Delivery-time URL validation, bounded DNS resolution, and SSRF protection."""

from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass
import ipaddress
import os
import re
import socket
import threading
import time
from typing import Any, Literal
from urllib.parse import urlsplit

from app.core.config import settings

SSRFErrorClass = Literal["dns_error", "timeout", "configuration_error"]
ResolverFn = Callable[[str, int], Sequence[tuple[Any, ...]]]

MAX_DNS_WORKERS = 4
_DNS_EXECUTOR = ThreadPoolExecutor(
    max_workers=MAX_DNS_WORKERS,
    thread_name_prefix="relayops-dns",
)
_DNS_SEMAPHORE = threading.BoundedSemaphore(MAX_DNS_WORKERS)


def _reset_dns_executor_after_fork() -> None:
    """Discard inherited executor synchronization state in a Celery child process."""
    global _DNS_EXECUTOR, _DNS_SEMAPHORE
    # Do not shut down the inherited executor: after fork its worker threads no
    # longer exist, and touching inherited locks can deadlock the child.
    _DNS_EXECUTOR = ThreadPoolExecutor(
        max_workers=MAX_DNS_WORKERS,
        thread_name_prefix="relayops-dns",
    )
    _DNS_SEMAPHORE = threading.BoundedSemaphore(MAX_DNS_WORKERS)


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_dns_executor_after_fork)

_DNS_LABEL_PATTERN = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_NUMERIC_OR_HEX_LABEL_PATTERN = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)")

PROHIBITED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
    }
)
PROHIBITED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
)
CLOUD_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)


class SSRFValidationError(Exception):
    """Structured error raised when destination validation or DNS resolution fails.

    Messages are intentionally generic and never echo resolved internal IPs,
    query strings, credentials, or secrets.
    """

    def __init__(
        self,
        message: str,
        *,
        error_class: SSRFErrorClass,
        retryable: bool,
    ) -> None:
        super().__init__(message)
        self.error_class: SSRFErrorClass = error_class
        self.retryable = retryable


@dataclass(frozen=True)
class ResolvedAddress:
    """Single validated numeric IP address and socket family for transport pinning."""

    ip: str
    family: int
    port: int


@dataclass(frozen=True)
class ValidatedDestination:
    """Immutable validated destination and pinned numeric addresses."""

    url: str
    scheme: str
    hostname: str
    port: int
    addresses: tuple[ResolvedAddress, ...]


def is_prohibited_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP address is unsafe for outbound webhook delivery."""
    if ip in CLOUD_METADATA_IPS:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        mapped = ip.ipv4_mapped
        if mapped in CLOUD_METADATA_IPS or _is_non_global_ip(mapped):
            return True
    return _is_non_global_ip(ip)


def _is_non_global_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


def _parse_validated_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if not isinstance(raw_ip, str) or not raw_ip or "%" in raw_ip:
        raise SSRFValidationError(
            "Destination IP address is invalid",
            error_class="configuration_error",
            retryable=False,
        )
    try:
        ip = ipaddress.ip_address(raw_ip)
    except ValueError as exc:
        raise SSRFValidationError(
            "Destination IP address is invalid",
            error_class="configuration_error",
            retryable=False,
        ) from exc
    if is_prohibited_ip(ip):
        raise SSRFValidationError(
            "Destination IP address is prohibited",
            error_class="configuration_error",
            retryable=False,
        )
    return ip


def _canonicalize_hostname(raw_hostname: str) -> tuple[str, bool]:
    """Validate and canonicalize a hostname or IP literal.

    Returns (canonical_ascii_hostname, is_ip_literal).
    """
    if not raw_hostname or "%" in raw_hostname or any(ch.isspace() for ch in raw_hostname):
        raise SSRFValidationError(
            "Destination URL hostname is invalid",
            error_class="configuration_error",
            retryable=False,
        )

    try:
        ip_literal = ipaddress.ip_address(raw_hostname)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        return str(ip_literal), True

    # Strip at most one trailing DNS root dot; multiple trailing dots remain invalid.
    candidate = raw_hostname[:-1] if raw_hostname.endswith(".") else raw_hostname
    if not candidate:
        raise SSRFValidationError(
            "Destination URL hostname is invalid",
            error_class="configuration_error",
            retryable=False,
        )

    try:
        ascii_host = candidate.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError) as exc:
        raise SSRFValidationError(
            "Destination URL hostname is invalid",
            error_class="configuration_error",
            retryable=False,
        ) from exc

    if not ascii_host or len(ascii_host) > 253:
        raise SSRFValidationError(
            "Destination URL hostname is invalid",
            error_class="configuration_error",
            retryable=False,
        )

    labels = ascii_host.split(".")
    if any(not label or len(label) > 63 for label in labels):
        raise SSRFValidationError(
            "Destination URL hostname is invalid",
            error_class="configuration_error",
            retryable=False,
        )

    for label in labels:
        if not _DNS_LABEL_PATTERN.fullmatch(label):
            raise SSRFValidationError(
                "Destination URL hostname is invalid",
                error_class="configuration_error",
                retryable=False,
            )

    # Reject malformed numeric/hex/octal hostnames (e.g. 127.1, 0x7f000001, 2130706433)
    # and all-numeric TLDs rather than passing them to OS getaddrinfo/inet_aton.
    if all(_NUMERIC_OR_HEX_LABEL_PATTERN.fullmatch(label) for label in labels) or labels[-1].isdigit():
        raise SSRFValidationError(
            "Destination URL hostname is invalid",
            error_class="configuration_error",
            retryable=False,
        )

    if ascii_host in PROHIBITED_HOSTNAMES or ascii_host.endswith(PROHIBITED_HOST_SUFFIXES):
        raise SSRFValidationError(
            "Destination hostname is prohibited",
            error_class="configuration_error",
            retryable=False,
        )

    return ascii_host, False


def _validate_netloc_and_port(netloc: str, scheme: str) -> int:
    """Validate authority syntax and extract port without allowing empty ports."""
    if not netloc or "@" in netloc or "\\" in netloc:
        raise SSRFValidationError(
            "Destination URL authority is invalid",
            error_class="configuration_error",
            retryable=False,
        )

    if netloc.startswith("["):
        closing_idx = netloc.find("]")
        if closing_idx == -1:
            raise SSRFValidationError(
                "Destination URL authority is invalid",
                error_class="configuration_error",
                retryable=False,
            )
        remainder = netloc[closing_idx + 1 :]
        if remainder:
            if not remainder.startswith(":"):
                raise SSRFValidationError(
                    "Destination URL authority is invalid",
                    error_class="configuration_error",
                    retryable=False,
                )
            port_str = remainder[1:]
            if not port_str or not port_str.isascii() or not port_str.isdigit():
                raise SSRFValidationError(
                    "Destination URL port is invalid",
                    error_class="configuration_error",
                    retryable=False,
                )
    elif ":" in netloc:
        host_part, port_str = netloc.rsplit(":", 1)
        if not host_part or ":" in host_part:
            raise SSRFValidationError(
                "Destination URL authority is invalid",
                error_class="configuration_error",
                retryable=False,
            )
        if not port_str or not port_str.isascii() or not port_str.isdigit():
            raise SSRFValidationError(
                "Destination URL port is invalid",
                error_class="configuration_error",
                retryable=False,
            )

    return 443 if scheme == "https" else 80


def validate_destination_url(
    raw_url: str,
    *,
    allow_insecure_http: bool | None = None,
    allow_custom_ports: bool | None = None,
    allowed_ports: Sequence[int] | None = None,
) -> tuple[str, str, str, int]:
    """Validate URL syntax, scheme, credentials, fragments, hostname, and port policy.

    Returns (normalized_url, scheme, canonical_hostname, port).
    """
    allow_http = (
        settings.DELIVERY_ALLOW_INSECURE_HTTP
        if allow_insecure_http is None
        else allow_insecure_http
    )
    custom_ports = (
        settings.DELIVERY_ALLOW_CUSTOM_PORTS
        if allow_custom_ports is None
        else allow_custom_ports
    )
    port_allowlist = (
        set(settings.DELIVERY_ALLOWED_PORTS)
        if allowed_ports is None
        else set(allowed_ports)
    )

    if not isinstance(raw_url, str):
        raise SSRFValidationError(
            "Destination URL must be a string",
            error_class="configuration_error",
            retryable=False,
        )
    url = raw_url.strip()
    if (
        not url
        or len(url) > 2048
        or "\\" in url
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url)
    ):
        raise SSRFValidationError(
            "Destination URL is malformed",
            error_class="configuration_error",
            retryable=False,
        )
    if "#" in url:
        raise SSRFValidationError(
            "Destination URL must not contain a fragment",
            error_class="configuration_error",
            retryable=False,
        )

    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise SSRFValidationError(
            "Destination URL is malformed",
            error_class="configuration_error",
            retryable=False,
        ) from exc

    scheme = parsed.scheme.lower()
    if scheme == "https":
        pass
    elif scheme == "http":
        if not allow_http:
            raise SSRFValidationError(
                "Destination URL scheme must be https",
                error_class="configuration_error",
                retryable=False,
            )
    else:
        raise SSRFValidationError(
            "Destination URL scheme is not supported",
            error_class="configuration_error",
            retryable=False,
        )

    try:
        username = parsed.username
        password = parsed.password
        raw_hostname = parsed.hostname
        explicit_port = parsed.port
    except ValueError as exc:
        raise SSRFValidationError(
            "Destination URL authority is invalid",
            error_class="configuration_error",
            retryable=False,
        ) from exc

    if username is not None or password is not None:
        raise SSRFValidationError(
            "Destination URL must not contain credentials",
            error_class="configuration_error",
            retryable=False,
        )

    default_port = _validate_netloc_and_port(parsed.netloc, scheme)
    if not raw_hostname:
        raise SSRFValidationError(
            "Destination URL hostname is invalid",
            error_class="configuration_error",
            retryable=False,
        )

    port = explicit_port if explicit_port is not None else default_port
    if not (1 <= port <= 65535):
        raise SSRFValidationError(
            "Destination URL port is out of range",
            error_class="configuration_error",
            retryable=False,
        )

    if not custom_ports:
        if port != 443:
            raise SSRFValidationError(
                "Destination URL port is not permitted",
                error_class="configuration_error",
                retryable=False,
            )
    elif port not in port_allowlist:
        raise SSRFValidationError(
            "Destination URL port is not in the allowed port list",
            error_class="configuration_error",
            retryable=False,
        )

    canonical_host, _is_ip = _canonicalize_hostname(raw_hostname)
    return url, scheme, canonical_host, port


def _bounded_getaddrinfo(
    hostname: str,
    port: int,
    *,
    timeout_seconds: float,
) -> Sequence[tuple[Any, ...]]:
    """Run blocking socket.getaddrinfo inside a bounded worker pool with a wall-clock timeout.

    A single monotonic deadline covers both capacity waiting and resolver waiting.
    Python's stdlib getaddrinfo(3) cannot be interrupted mid-syscall, so a bounded
    semaphore + fixed-size ThreadPoolExecutor prevents unbounded threads under
    repeated hangs. Cancellation only cancels queued work; it cannot stop a running
    operating-system DNS lookup.
    """
    deadline = time.monotonic() + timeout_seconds
    remaining = max(0.0, deadline - time.monotonic())
    if remaining <= 0 or not _DNS_SEMAPHORE.acquire(timeout=remaining):
        raise TimeoutError("DNS resolver capacity exhausted")

    try:
        future = _DNS_EXECUTOR.submit(
            socket.getaddrinfo,
            hostname,
            port,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
    except Exception:
        _DNS_SEMAPHORE.release()
        raise

    future.add_done_callback(lambda _fut: _DNS_SEMAPHORE.release())
    remaining = max(0.0, deadline - time.monotonic())
    try:
        return future.result(timeout=remaining)
    except FuturesTimeoutError as exc:
        future.cancel()
        raise TimeoutError("DNS resolution timed out") from exc


def _validate_sockaddr(family: int, sockaddr: object, expected_port: int) -> str:
    """Validate complete IPv4/IPv6 sockaddr tuple structure, port, and IPv6 scope ID."""
    if not isinstance(sockaddr, tuple):
        raise SSRFValidationError(
            "Destination DNS resolution returned an invalid socket address",
            error_class="configuration_error",
            retryable=False,
        )

    if family == socket.AF_INET:
        if len(sockaddr) != 2:
            raise SSRFValidationError(
                "Destination DNS resolution returned an invalid IPv4 socket address",
                error_class="configuration_error",
                retryable=False,
            )
        raw_ip, resolved_port = sockaddr
    elif family == socket.AF_INET6:
        if len(sockaddr) != 4:
            raise SSRFValidationError(
                "Destination DNS resolution returned an invalid IPv6 socket address",
                error_class="configuration_error",
                retryable=False,
            )
        raw_ip, resolved_port, flowinfo, scope_id = sockaddr
        if (
            not isinstance(flowinfo, int)
            or isinstance(flowinfo, bool)
            or flowinfo < 0
            or not isinstance(scope_id, int)
            or isinstance(scope_id, bool)
            or scope_id != 0
        ):
            raise SSRFValidationError(
                "Destination DNS resolution returned an invalid IPv6 socket address",
                error_class="configuration_error",
                retryable=False,
            )
    else:
        raise SSRFValidationError(
            "Destination DNS resolution returned an unsupported address family",
            error_class="configuration_error",
            retryable=False,
        )

    if (
        not isinstance(resolved_port, int)
        or isinstance(resolved_port, bool)
        or resolved_port != expected_port
    ):
        raise SSRFValidationError(
            "Destination DNS resolution returned an unexpected port",
            error_class="configuration_error",
            retryable=False,
        )

    parsed_ip = _parse_validated_ip(raw_ip)
    expected_version = 4 if family == socket.AF_INET else 6
    if parsed_ip.version != expected_version:
        raise SSRFValidationError(
            "Destination DNS resolution returned an address-family mismatch",
            error_class="configuration_error",
            retryable=False,
        )
    return str(parsed_ip)


def resolve_and_validate_destination(
    raw_url: str,
    *,
    allow_insecure_http: bool | None = None,
    allow_custom_ports: bool | None = None,
    allowed_ports: Sequence[int] | None = None,
    dns_timeout_seconds: float | None = None,
    resolver: ResolverFn | None = None,
) -> ValidatedDestination:
    """Validate destination URL, resolve all terminal A/AAAA records, and verify every IP."""
    url, scheme, hostname, port = validate_destination_url(
        raw_url,
        allow_insecure_http=allow_insecure_http,
        allow_custom_ports=allow_custom_ports,
        allowed_ports=allowed_ports,
    )

    try:
        ip_literal = ipaddress.ip_address(hostname)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        _parse_validated_ip(str(ip_literal))
        family = socket.AF_INET if ip_literal.version == 4 else socket.AF_INET6
        return ValidatedDestination(
            url=url,
            scheme=scheme,
            hostname=hostname,
            port=port,
            addresses=(ResolvedAddress(ip=str(ip_literal), family=family, port=port),),
        )

    timeout_val = (
        min(
            float(settings.DELIVERY_HTTP_CONNECT_TIMEOUT_SECONDS),
            float(settings.DELIVERY_HTTP_DEADLINE_SECONDS),
        )
        if dns_timeout_seconds is None
        else float(dns_timeout_seconds)
    )
    if timeout_val <= 0:
        raise SSRFValidationError(
            "Destination DNS timeout must be positive",
            error_class="configuration_error",
            retryable=False,
        )

    try:
        if resolver is not None:
            addr_info = resolver(hostname, port)
        else:
            addr_info = _bounded_getaddrinfo(hostname, port, timeout_seconds=timeout_val)
    except (socket.timeout, TimeoutError) as exc:
        raise SSRFValidationError(
            "Destination DNS resolution timed out",
            error_class="timeout",
            retryable=True,
        ) from exc
    except socket.gaierror as exc:
        permanent_errnos = {
            errno_val
            for errno_val in (
                getattr(socket, "EAI_NONAME", None),
                getattr(socket, "EAI_NODATA", None),
            )
            if errno_val is not None
        }
        if exc.errno in permanent_errnos:
            raise SSRFValidationError(
                "Destination hostname could not be resolved",
                error_class="configuration_error",
                retryable=False,
            ) from exc
        raise SSRFValidationError(
            "Destination DNS resolution failed temporarily",
            error_class="dns_error",
            retryable=True,
        ) from exc

    if not addr_info:
        raise SSRFValidationError(
            "Destination DNS resolution returned no addresses",
            error_class="configuration_error",
            retryable=False,
        )

    validated: list[ResolvedAddress] = []
    seen: set[tuple[str, int, int]] = set()
    for entry in addr_info:
        if not isinstance(entry, tuple) or len(entry) != 5:
            raise SSRFValidationError(
                "Destination DNS resolution returned an invalid record",
                error_class="configuration_error",
                retryable=False,
            )
        family, sockaddr = entry[0], entry[4]
        canonical_ip = _validate_sockaddr(family, sockaddr, port)
        key = (canonical_ip, family, port)
        if key not in seen:
            seen.add(key)
            validated.append(ResolvedAddress(ip=canonical_ip, family=family, port=port))

    if not validated:
        raise SSRFValidationError(
            "Destination DNS resolution returned no usable addresses",
            error_class="configuration_error",
            retryable=False,
        )

    return ValidatedDestination(
        url=url,
        scheme=scheme,
        hostname=hostname,
        port=port,
        addresses=tuple(validated),
    )
