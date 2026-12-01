"""Canonical payload serialization and HMAC-SHA256 webhook signing."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import hashlib
import hmac
import json
import re
from typing import TYPE_CHECKING, Any
from urllib.parse import quote
import uuid

if TYPE_CHECKING:
    from app.models import Endpoint

SIGNATURE_DOMAIN = b"relayops-v1"
SIGNATURE_VERSION_PREFIX = "v1="
SIGNATURE_HEADER_PATTERN = re.compile(r"v1=[0-9a-f]{64}")


class SigningError(ValueError):
    """Raised when webhook signing inputs are invalid.

    Error messages intentionally avoid echoing secrets or complete payloads.
    """


@dataclass(frozen=True)
class SignedWebhookPayload:
    """Canonical body bytes and RelayOps headers for an outbound webhook request."""

    body_bytes: bytes
    headers: dict[str, str]
    event_id: str
    encoded_event_type: str
    timestamp: str
    signature: str


def _validate_json_keys(value: Any) -> None:
    """Recursively ensure every JSON object key in the payload is a string."""
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise SigningError("Event payload object keys must be strings")
            _validate_json_keys(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _validate_json_keys(item)


def serialize_canonical_json(payload: Mapping[str, Any]) -> bytes:
    """Serialize a mapping into deterministic compact UTF-8 JSON bytes."""
    if not isinstance(payload, Mapping):
        raise SigningError("Event payload must be a JSON object")
    _validate_json_keys(payload)
    try:
        serialized = json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        return serialized.encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise SigningError("Event payload is not valid canonical JSON") from exc


def canonicalize_event_id(event_id: uuid.UUID | str) -> bytes:
    """Validate and return a canonical lowercase hyphenated UUID as ASCII bytes."""
    if isinstance(event_id, uuid.UUID):
        canonical = str(event_id)
    elif isinstance(event_id, str):
        try:
            parsed = uuid.UUID(event_id)
        except ValueError as exc:
            raise SigningError("event_id is not a valid UUID") from exc
        canonical = str(parsed)
        if event_id != canonical:
            raise SigningError("event_id must be in canonical lowercase hyphenated form")
    else:
        raise SigningError("event_id must be a UUID or canonical UUID string")
    return canonical.encode("ascii")


def encode_event_type(event_type: str) -> bytes:
    """Validate and percent-encode an event type as deterministic ASCII bytes."""
    if not isinstance(event_type, str) or not event_type or not event_type.strip():
        raise SigningError("event_type must be a non-empty string")
    for ch in event_type:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or (0x80 <= code <= 0x9F):
            raise SigningError("event_type must not contain control characters")
    encoded = quote(event_type, safe="", encoding="utf-8", errors="strict")
    return encoded.encode("ascii")


def canonicalize_timestamp(timestamp: int | str) -> bytes:
    """Validate a Unix epoch timestamp and return canonical ASCII decimal bytes."""
    if isinstance(timestamp, bool):
        raise SigningError("timestamp must not be a boolean")
    if isinstance(timestamp, int):
        if timestamp < 0:
            raise SigningError("timestamp must be nonnegative")
        return str(timestamp).encode("ascii")
    if isinstance(timestamp, str):
        if not timestamp or not timestamp.isascii() or not timestamp.isdigit():
            raise SigningError("timestamp string must contain ASCII digits only")
        if len(timestamp) > 1 and timestamp.startswith("0"):
            raise SigningError("timestamp string must be canonical decimal without leading zeros")
        return timestamp.encode("ascii")
    raise SigningError("timestamp must be a nonnegative integer or canonical digit string")


def build_signature_input(
    *,
    timestamp_ascii: bytes,
    event_id_ascii: bytes,
    encoded_event_type_ascii: bytes,
    body_bytes: bytes,
) -> bytes:
    """Construct the exact relayops-v1 byte sequence signed with HMAC-SHA256."""
    return (
        SIGNATURE_DOMAIN
        + b"\n"
        + timestamp_ascii
        + b"\n"
        + event_id_ascii
        + b"\n"
        + encoded_event_type_ascii
        + b"\n"
        + body_bytes
    )


def compute_signature_header(
    *,
    signing_secret: str,
    timestamp_ascii: bytes,
    event_id_ascii: bytes,
    encoded_event_type_ascii: bytes,
    body_bytes: bytes,
) -> str:
    """Compute the `v1=<hex>` HMAC-SHA256 signature header value."""
    if not isinstance(signing_secret, str) or not signing_secret:
        raise SigningError("signing_secret must be a non-empty string")
    signing_input = build_signature_input(
        timestamp_ascii=timestamp_ascii,
        event_id_ascii=event_id_ascii,
        encoded_event_type_ascii=encoded_event_type_ascii,
        body_bytes=body_bytes,
    )
    digest = hmac.new(
        signing_secret.encode("utf-8"),
        signing_input,
        hashlib.sha256,
    ).hexdigest()
    return f"{SIGNATURE_VERSION_PREFIX}{digest}"


def sign_webhook_payload(
    *,
    signing_secret: str,
    event_id: uuid.UUID | str,
    event_type: str,
    payload: Mapping[str, Any],
    timestamp: int | str,
) -> SignedWebhookPayload:
    """Serialize payload canonically and produce RelayOps signature and headers."""
    timestamp_ascii = canonicalize_timestamp(timestamp)
    event_id_ascii = canonicalize_event_id(event_id)
    encoded_event_type_ascii = encode_event_type(event_type)
    body_bytes = serialize_canonical_json(payload)
    signature = compute_signature_header(
        signing_secret=signing_secret,
        timestamp_ascii=timestamp_ascii,
        event_id_ascii=event_id_ascii,
        encoded_event_type_ascii=encoded_event_type_ascii,
        body_bytes=body_bytes,
    )

    event_id_str = event_id_ascii.decode("ascii")
    encoded_event_type_str = encoded_event_type_ascii.decode("ascii")
    timestamp_str = timestamp_ascii.decode("ascii")

    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "X-RelayOps-Event-Id": event_id_str,
        "X-RelayOps-Event-Type": encoded_event_type_str,
        "X-RelayOps-Timestamp": timestamp_str,
        "X-RelayOps-Signature": signature,
        "User-Agent": "RelayOps-Webhook/1.0",
    }
    return SignedWebhookPayload(
        body_bytes=body_bytes,
        headers=headers,
        event_id=event_id_str,
        encoded_event_type=encoded_event_type_str,
        timestamp=timestamp_str,
        signature=signature,
    )


def sign_endpoint_webhook(
    *,
    endpoint: Endpoint,
    event_id: uuid.UUID | str,
    event_type: str,
    payload: Mapping[str, Any],
    timestamp: int | str,
) -> SignedWebhookPayload:
    """Decrypt the endpoint signing secret and sign the webhook payload."""
    from app.services.endpoint_service import get_decrypted_signing_secret

    signing_secret = get_decrypted_signing_secret(endpoint)
    return sign_webhook_payload(
        signing_secret=signing_secret,
        event_id=event_id,
        event_type=event_type,
        payload=payload,
        timestamp=timestamp,
    )


def verify_webhook_signature(
    *,
    signing_secret: str,
    signature_header: object,
    timestamp: int | str,
    event_id: uuid.UUID | str,
    event_type: str,
    body_bytes: bytes,
) -> bool:
    """Verify a webhook signature header using constant-time comparison."""
    if not isinstance(signature_header, str) or not SIGNATURE_HEADER_PATTERN.fullmatch(
        signature_header
    ):
        return False
    timestamp_ascii = canonicalize_timestamp(timestamp)
    event_id_ascii = canonicalize_event_id(event_id)
    encoded_event_type_ascii = encode_event_type(event_type)
    expected = compute_signature_header(
        signing_secret=signing_secret,
        timestamp_ascii=timestamp_ascii,
        event_id_ascii=event_id_ascii,
        encoded_event_type_ascii=encoded_event_type_ascii,
        body_bytes=body_bytes,
    )
    return hmac.compare_digest(expected, signature_header)
