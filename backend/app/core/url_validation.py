import ipaddress
import socket
from urllib.parse import urlsplit

ALLOWED_SCHEMES = {"http", "https"}
DISALLOWED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
}
DISALLOWED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
)


def _is_disallowed_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP address is private, loopback, link-local, or non-global."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


def validate_webhook_url(raw_url: str) -> str:
    """Validate a webhook URL and reject unsupported schemes or internal/private targets.

    Note: Registration-time DNS checks mitigate obvious SSRF targets, but cannot
    prevent DNS rebinding (TOCTOU). Actual webhook delivery must re-resolve and
    validate the target IP at connection time.
    """
    url = raw_url.strip()
    if not url or len(url) > 2048:
        raise ValueError("Webhook URL must be between 1 and 2048 characters")

    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError("Webhook URL scheme must be http or https")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Webhook URL must not contain embedded credentials")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Webhook URL must include a valid hostname")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Webhook URL contains an invalid port") from exc

    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Webhook URL port must be between 1 and 65535")

    normalized_host = hostname.rstrip(".").lower()
    if (
        normalized_host in DISALLOWED_HOSTNAMES
        or normalized_host.endswith(DISALLOWED_HOST_SUFFIXES)
    ):
        raise ValueError("Webhook URL cannot target localhost or internal hostnames")

    try:
        ip_literal = ipaddress.ip_address(normalized_host)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if _is_disallowed_ip(ip_literal):
            raise ValueError("Webhook URL cannot target private or internal IP addresses")
        return url

    # Best-effort DNS check when network resolution is available.
    target_port = port if port is not None else (443 if scheme == "https" else 80)
    try:
        addr_info = socket.getaddrinfo(
            normalized_host,
            target_port,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror:
        return url

    for _family, _type, _proto, _canonname, sockaddr in addr_info:
        resolved_ip_str = sockaddr[0]
        try:
            resolved_ip = ipaddress.ip_address(resolved_ip_str.split("%")[0])
        except ValueError:
            continue
        if _is_disallowed_ip(resolved_ip):
            raise ValueError("Webhook URL resolves to a private or internal IP address")

    return url
