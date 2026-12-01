from copy import deepcopy
import hashlib
import hmac
import logging
from urllib.parse import unquote
import uuid

import pytest

from app.core.security import SecretDecryptionError, encrypt_signing_secret
from app.models import Endpoint
from app.services.http_delivery.signing import (
    SigningError,
    build_signature_input,
    canonicalize_event_id,
    canonicalize_timestamp,
    encode_event_type,
    serialize_canonical_json,
    sign_endpoint_webhook,
    sign_webhook_payload,
    verify_webhook_signature,
)

FIXED_EVENT_ID = uuid.UUID("550e8400-e29b-41d4-a716-446655440000")
FIXED_TIMESTAMP = 1733059200
TEST_SECRET = "whsec_test_secret_material_for_unit_tests_only"


def test_canonical_json_bytes_unicode_and_key_order() -> None:
    """Canonical JSON is compact UTF-8, key-sorted, and does not mutate input."""
    payload_a = {"b": 2, "a": "café", "nested": {"z": True, "a": [3, 1, "🚀"]}}
    payload_b = {"nested": {"a": [3, 1, "🚀"], "z": True}, "a": "café", "b": 2}
    snapshot = deepcopy(payload_a)

    bytes_a = serialize_canonical_json(payload_a)
    bytes_b = serialize_canonical_json(payload_b)

    assert bytes_a == bytes_b
    assert bytes_a == b'{"a":"caf\xc3\xa9","b":2,"nested":{"a":[3,1,"\xf0\x9f\x9a\x80"],"z":true}}'
    assert payload_a == snapshot


@pytest.mark.parametrize(
    "bad_payload",
    [
        {"val": float("nan")},
        {"val": float("inf")},
        {"val": float("-inf")},
        {"nested": [1, float("nan")]},
        {"bad": {1, 2, 3}},
        ["not", "a", "dict"],
        {1: "int-key"},
        {True: "bool-key"},
        {("a", "b"): "tuple-key"},
        {"nested": {1: "nested-int-key"}},
        {"nested_list": [{2: "list-nested-int-key"}]},
        {"surrogate": "\ud800"},
    ],
)
def test_canonical_json_rejects_nan_infinity_and_non_objects(bad_payload: object) -> None:
    """NaN, Infinity, non-string keys, surrogates, and non-mapping payloads are rejected."""
    with pytest.raises(SigningError) as exc_info:
        serialize_canonical_json(bad_payload)  # type: ignore[arg-type]
    assert "\ud800" not in str(exc_info.value)


def test_event_id_canonicalization_and_rejection() -> None:
    """Accept canonical lowercase hyphenated UUIDs; reject noncanonical/invalid values."""
    assert canonicalize_event_id(FIXED_EVENT_ID) == b"550e8400-e29b-41d4-a716-446655440000"
    assert (
        canonicalize_event_id("550e8400-e29b-41d4-a716-446655440000")
        == b"550e8400-e29b-41d4-a716-446655440000"
    )

    for bad_id in (
        "550E8400-E29B-41D4-A716-446655440000",  # uppercase
        "550e8400e29b41d4a716446655440000",  # no hyphens
        "{550e8400-e29b-41d4-a716-446655440000}",  # braces
        " 550e8400-e29b-41d4-a716-446655440000",  # leading space
        "not-a-uuid",
        12345,
    ):
        with pytest.raises(SigningError):
            canonicalize_event_id(bad_id)  # type: ignore[arg-type]


def test_event_type_encoding_and_control_char_rejection() -> None:
    """Event type is deterministically percent-encoded as ASCII and rejects control chars."""
    encoded = encode_event_type("invoice.paid/v1 café")
    assert encoded == b"invoice.paid%2Fv1%20caf%C3%A9"
    assert unquote(encoded.decode("ascii")) == "invoice.paid/v1 café"

    for bad_type in ("", "   ", "bad\nevent", "bad\revent", "bad\x00event", "bad\x7fevent", 42):
        with pytest.raises(SigningError):
            encode_event_type(bad_type)  # type: ignore[arg-type]


def test_timestamp_canonicalization_and_invalid_inputs() -> None:
    """Timestamps accept nonnegative ints or canonical digit strings and reject others."""
    assert canonicalize_timestamp(0) == b"0"
    assert canonicalize_timestamp("0") == b"0"
    assert canonicalize_timestamp(FIXED_TIMESTAMP) == b"1733059200"
    assert canonicalize_timestamp("1733059200") == b"1733059200"

    for bad_ts in (True, False, 1733059200.0, -1, "-1", "0123", "+123", "12.3", "", "abc", None):
        with pytest.raises(SigningError):
            canonicalize_timestamp(bad_ts)  # type: ignore[arg-type]


def test_exact_signature_input_and_known_hmac_vector() -> None:
    """Verify exact relayops-v1 signature input bytes and HMAC-SHA256 test vector."""
    payload = {"amount": 1500, "currency": "INR"}
    signed = sign_webhook_payload(
        signing_secret=TEST_SECRET,
        event_id=FIXED_EVENT_ID,
        event_type="payment.completed",
        payload=payload,
        timestamp=FIXED_TIMESTAMP,
    )

    expected_body = b'{"amount":1500,"currency":"INR"}'
    expected_input = (
        b"relayops-v1\n"
        b"1733059200\n"
        b"550e8400-e29b-41d4-a716-446655440000\n"
        b"payment.completed\n"
        b'{"amount":1500,"currency":"INR"}'
    )
    assert (
        build_signature_input(
            timestamp_ascii=b"1733059200",
            event_id_ascii=b"550e8400-e29b-41d4-a716-446655440000",
            encoded_event_type_ascii=b"payment.completed",
            body_bytes=expected_body,
        )
        == expected_input
    )

    expected_hex = hmac.new(
        TEST_SECRET.encode("utf-8"),
        expected_input,
        hashlib.sha256,
    ).hexdigest()
    assert signed.body_bytes == expected_body
    assert signed.signature == f"v1={expected_hex}"
    assert signed.headers["X-RelayOps-Event-Id"] == "550e8400-e29b-41d4-a716-446655440000"
    assert signed.headers["X-RelayOps-Event-Type"] == "payment.completed"
    assert signed.headers["X-RelayOps-Timestamp"] == "1733059200"
    assert signed.headers["X-RelayOps-Signature"] == f"v1={expected_hex}"
    assert signed.headers["Content-Type"] == "application/json; charset=utf-8"


def test_signature_changes_when_any_component_changes() -> None:
    """Changing timestamp, event_id, event_type, body, or secret changes the signature."""
    base = sign_webhook_payload(
        signing_secret=TEST_SECRET,
        event_id=FIXED_EVENT_ID,
        event_type="order.created",
        payload={"id": 1},
        timestamp=FIXED_TIMESTAMP,
    )
    diff_ts = sign_webhook_payload(
        signing_secret=TEST_SECRET,
        event_id=FIXED_EVENT_ID,
        event_type="order.created",
        payload={"id": 1},
        timestamp=FIXED_TIMESTAMP + 1,
    )
    diff_id = sign_webhook_payload(
        signing_secret=TEST_SECRET,
        event_id=uuid.UUID("550e8400-e29b-41d4-a716-446655440001"),
        event_type="order.created",
        payload={"id": 1},
        timestamp=FIXED_TIMESTAMP,
    )
    diff_type = sign_webhook_payload(
        signing_secret=TEST_SECRET,
        event_id=FIXED_EVENT_ID,
        event_type="order.updated",
        payload={"id": 1},
        timestamp=FIXED_TIMESTAMP,
    )
    diff_body = sign_webhook_payload(
        signing_secret=TEST_SECRET,
        event_id=FIXED_EVENT_ID,
        event_type="order.created",
        payload={"id": 2},
        timestamp=FIXED_TIMESTAMP,
    )
    diff_secret = sign_webhook_payload(
        signing_secret="whsec_different_secret",
        event_id=FIXED_EVENT_ID,
        event_type="order.created",
        payload={"id": 1},
        timestamp=FIXED_TIMESTAMP,
    )

    assert len({
        base.signature,
        diff_ts.signature,
        diff_id.signature,
        diff_type.signature,
        diff_body.signature,
        diff_secret.signature,
    }) == 6


def test_verify_webhook_signature_uses_constant_time_compare(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verification uses hmac.compare_digest and validates matching/mismatched signatures."""
    signed = sign_webhook_payload(
        signing_secret=TEST_SECRET,
        event_id=FIXED_EVENT_ID,
        event_type="order.created",
        payload={"ok": True},
        timestamp=FIXED_TIMESTAMP,
    )

    called = False
    real_compare_digest = hmac.compare_digest

    def _spy_compare_digest(a: str, b: str) -> bool:
        nonlocal called
        called = True
        return real_compare_digest(a, b)

    monkeypatch.setattr(hmac, "compare_digest", _spy_compare_digest)

    assert (
        verify_webhook_signature(
            signing_secret=TEST_SECRET,
            signature_header=signed.signature,
            timestamp=FIXED_TIMESTAMP,
            event_id=FIXED_EVENT_ID,
            event_type="order.created",
            body_bytes=signed.body_bytes,
        )
        is True
    )
    assert called is True
    assert (
        verify_webhook_signature(
            signing_secret=TEST_SECRET,
            signature_header="v1=" + ("0" * 64),
            timestamp=FIXED_TIMESTAMP,
            event_id=FIXED_EVENT_ID,
            event_type="order.created",
            body_bytes=signed.body_bytes,
        )
        is False
    )


@pytest.mark.parametrize(
    "malformed_header",
    [
        "v1=" + ("é" * 64),  # unicode
        "v2=" + ("a" * 64),  # unsupported version
        "a" * 64,  # missing prefix
        "v1=" + ("A" * 64),  # uppercase hex
        "v1=" + ("a" * 63),  # too short
        "v1=" + ("a" * 65),  # too long
        "v1=" + ("g" * 64),  # invalid hex char
        "v1=" + ("a" * 64) + "\n",  # trailing newline
        "v1=" + ("a" * 64) + "\r\n",  # trailing CRLF
        "",
        None,
        12345,
        b"v1=" + (b"a" * 64),
    ],
)
def test_verify_webhook_signature_rejects_malformed_headers(malformed_header: object) -> None:
    """Malformed, non-ASCII, wrong-version, or non-string headers return False without TypeError."""
    signed = sign_webhook_payload(
        signing_secret=TEST_SECRET,
        event_id=FIXED_EVENT_ID,
        event_type="order.created",
        payload={"ok": True},
        timestamp=FIXED_TIMESTAMP,
    )
    assert (
        verify_webhook_signature(
            signing_secret=TEST_SECRET,
            signature_header=malformed_header,
            timestamp=FIXED_TIMESTAMP,
            event_id=FIXED_EVENT_ID,
            event_type="order.created",
            body_bytes=signed.body_bytes,
        )
        is False
    )


def test_verify_webhook_signature_rejects_valid_signature_with_trailing_newlines() -> None:
    """Valid signature with trailing LF or CRLF must be rejected."""
    signed = sign_webhook_payload(
        signing_secret=TEST_SECRET,
        event_id=FIXED_EVENT_ID,
        event_type="order.created",
        payload={"ok": True},
        timestamp=FIXED_TIMESTAMP,
    )
    for suffix in ("\n", "\r\n"):
        assert (
            verify_webhook_signature(
                signing_secret=TEST_SECRET,
                signature_header=signed.signature + suffix,
                timestamp=FIXED_TIMESTAMP,
                event_id=FIXED_EVENT_ID,
                event_type="order.created",
                body_bytes=signed.body_bytes,
            )
            is False
        )


def test_sign_endpoint_webhook_and_no_secret_leakage(caplog: pytest.LogCaptureFixture) -> None:
    """Endpoint helper decrypts stored secret, signs, and never leaks secrets in logs or errors."""
    endpoint_id = uuid.uuid4()
    ciphertext, nonce = encrypt_signing_secret(
        TEST_SECRET,
        associated_data=str(endpoint_id).encode("utf-8"),
    )
    endpoint = Endpoint(
        id=endpoint_id,
        user_id=uuid.uuid4(),
        url="https://hooks.example.com/events",
        signing_secret_ciphertext=ciphertext,
        signing_secret_nonce=nonce,
        signing_secret_key_version=1,
    )

    with caplog.at_level(logging.DEBUG):
        signed = sign_endpoint_webhook(
            endpoint=endpoint,
            event_id=FIXED_EVENT_ID,
            event_type="invoice.paid",
            payload={"invoice": "inv_1"},
            timestamp=FIXED_TIMESTAMP,
        )
    assert TEST_SECRET not in caplog.text
    assert TEST_SECRET not in repr(signed)

    # Corrupted ciphertext must raise SecretDecryptionError without leaking key or secret
    bad_endpoint = Endpoint(
        id=endpoint_id,
        user_id=endpoint.user_id,
        url=endpoint.url,
        signing_secret_ciphertext="corrupted",
        signing_secret_nonce=nonce,
        signing_secret_key_version=1,
    )
    with pytest.raises(SecretDecryptionError) as exc_info:
        sign_endpoint_webhook(
            endpoint=bad_endpoint,
            event_id=FIXED_EVENT_ID,
            event_type="invoice.paid",
            payload={"invoice": "inv_1"},
            timestamp=FIXED_TIMESTAMP,
        )
    assert TEST_SECRET not in str(exc_info.value)
