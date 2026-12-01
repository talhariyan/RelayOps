"""Single-request synchronous webhook delivery without database or task coupling."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import socket
import ssl
import time
from typing import Any, Literal
import uuid

import httpx

from app.core.config import settings
from app.services.http_delivery.signing import SigningError, sign_webhook_payload
from app.services.http_delivery.ssrf import SSRFValidationError, ValidatedDestination
from app.services.http_delivery.transport import PinnedTransportError, create_pinned_client

DeliveryOutcome = Literal["succeeded", "retryable_failure", "permanent_failure"]


@dataclass(frozen=True)
class DeliveryResult:
    """Structural match for the delivery lifecycle's normalized result contract."""

    outcome: DeliveryOutcome
    duration_ms: int
    response_status: int | None = None
    error_class: str | None = None
    retry_after_seconds: float | None = None


def _result(
    outcome: DeliveryOutcome,
    started_at: float,
    *,
    response_status: int | None = None,
    error_class: str | None = None,
    retry_after_seconds: float | None = None,
) -> DeliveryResult:
    duration_ms = max(0, int((time.monotonic() - started_at) * 1000))
    return DeliveryResult(
        outcome=outcome,
        duration_ms=duration_ms,
        response_status=response_status,
        error_class=error_class,
        retry_after_seconds=retry_after_seconds,
    )


def _retry_after_seconds(response: httpx.Response) -> float | None:
    """Parse one Retry-After value without retaining or logging its raw text."""
    values = [
        value.decode("latin-1")
        for name, value in response.headers.raw
        if name.lower() == b"retry-after"
    ]
    if len(values) != 1:
        return None
    value = values[0].strip()
    if value.isascii() and value.isdigit():
        try:
            return float(int(value))
        except (OverflowError, ValueError):
            return None
    try:
        retry_at = parsedate_to_datetime(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if retry_at.tzinfo is None:
        retry_at = retry_at.replace(tzinfo=timezone.utc)
    return max(0.0, (retry_at - datetime.now(timezone.utc)).total_seconds())


def _is_certificate_verification_failure(exc: BaseException) -> bool:
    pending: list[BaseException] = [exc]
    visited: set[int] = set()
    while pending:
        current = pending.pop()
        if id(current) in visited:
            continue
        visited.add(id(current))
        if isinstance(current, (ssl.SSLCertVerificationError, ssl.CertificateError)):
            return True
        if current.__cause__ is not None:
            pending.append(current.__cause__)
        if current.__context__ is not None:
            pending.append(current.__context__)
    return False


def _classify_exception(exc: BaseException) -> tuple[DeliveryOutcome, str]:
    if isinstance(exc, SSRFValidationError):
        if exc.error_class == "timeout":
            return "retryable_failure", "timeout"
        if exc.error_class == "dns_error":
            return "retryable_failure", "dns_error"
        return "permanent_failure", "configuration_error"
    if isinstance(exc, (SigningError, PinnedTransportError, httpx.InvalidURL, ValueError)):
        return "permanent_failure", "configuration_error"
    if _is_certificate_verification_failure(exc):
        return "permanent_failure", "tls_error"
    if isinstance(exc, (httpx.TimeoutException, socket.timeout, TimeoutError)):
        return "retryable_failure", "timeout"
    if isinstance(exc, (httpx.NetworkError, OSError)):
        return "retryable_failure", "connection_error"
    if isinstance(exc, httpx.ProtocolError):
        return "retryable_failure", "connection_error"
    return "retryable_failure", "unknown"


def _response_limit_exceeded(response: httpx.Response) -> bool:
    raw_headers = response.headers.raw
    if len(raw_headers) > settings.DELIVERY_MAX_RESPONSE_HEADERS:
        return True
    aggregate_size = sum(len(name) + 2 + len(value) + 2 for name, value in raw_headers) + 2
    return aggregate_size > settings.DELIVERY_MAX_RESPONSE_HEADER_BYTES


def _response_status_result(response: httpx.Response, started_at: float) -> DeliveryResult:
    status = response.status_code
    if 200 <= status < 300:
        return _result("succeeded", started_at, response_status=status)
    if status in {408, 425, 429}:
        return _result(
            "retryable_failure",
            started_at,
            response_status=status,
            retry_after_seconds=_retry_after_seconds(response),
        )
    if 500 <= status < 600:
        return _result(
            "retryable_failure",
            started_at,
            response_status=status,
            error_class="http_5xx",
            retry_after_seconds=_retry_after_seconds(response),
        )
    if 400 <= status < 500:
        return _result(
            "permanent_failure",
            started_at,
            response_status=status,
            error_class="http_4xx",
        )
    # Redirects are not followed; they are permanent delivery failures.
    return _result(
        "permanent_failure",
        started_at,
        response_status=status,
        error_class="invalid_response",
    )


def deliver_webhook(
    destination: ValidatedDestination,
    *,
    signing_secret: str,
    event_id: uuid.UUID | str,
    event_type: str,
    payload: Mapping[str, Any],
    timestamp: int | str | None = None,
) -> DeliveryResult:
    """Send one signed POST and return a safe normalized outcome.

    The caller must provide a destination produced by the SSRF validator and a
    signing secret obtained through the existing secret-management layer. This
    function never logs request or response content and never retries requests.
    """
    started_at = time.monotonic()
    deadline = started_at + settings.DELIVERY_HTTP_DEADLINE_SECONDS
    try:
        if not isinstance(destination, ValidatedDestination):
            raise ValueError("destination must be a validated destination")
        signed = sign_webhook_payload(
            signing_secret=signing_secret,
            event_id=event_id,
            event_type=event_type,
            payload=payload,
            timestamp=int(time.time()) if timestamp is None else timestamp,
        )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return _result("retryable_failure", started_at, error_class="timeout")

        timeout = httpx.Timeout(
            connect=min(settings.DELIVERY_HTTP_CONNECT_TIMEOUT_SECONDS, remaining),
            read=min(settings.DELIVERY_HTTP_READ_TIMEOUT_SECONDS, remaining),
            write=min(settings.DELIVERY_HTTP_WRITE_TIMEOUT_SECONDS, remaining),
            pool=min(settings.DELIVERY_HTTP_POOL_TIMEOUT_SECONDS, remaining),
        )
        with create_pinned_client(
            destination,
            timeout=timeout,
            deadline_monotonic=deadline,
        ) as client:
            with client.stream(
                "POST",
                destination.url,
                content=signed.body_bytes,
                headers=signed.headers,
            ) as response:
                if _response_limit_exceeded(response):
                    return _result(
                        "permanent_failure",
                        started_at,
                        response_status=response.status_code,
                        error_class="invalid_response",
                    )

                received_bytes = 0
                for chunk in response.iter_raw(chunk_size=8192):
                    received_bytes += len(chunk)
                    if received_bytes > settings.DELIVERY_MAX_RESPONSE_BYTES:
                        return _result(
                            "permanent_failure",
                            started_at,
                            response_status=response.status_code,
                            error_class="invalid_response",
                        )
                    if time.monotonic() >= deadline:
                        return _result(
                            "retryable_failure",
                            started_at,
                            response_status=response.status_code,
                            error_class="timeout",
                        )
                if time.monotonic() >= deadline:
                    return _result(
                        "retryable_failure",
                        started_at,
                        response_status=response.status_code,
                        error_class="timeout",
                    )
                return _response_status_result(response, started_at)
    except Exception as exc:
        # Return safe classifications only; never include exception strings, URL,
        # credentials, signature values, or response/request data in the result.
        outcome, error_class = _classify_exception(exc)
        return _result(outcome, started_at, error_class=error_class)
