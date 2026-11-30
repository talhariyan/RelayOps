import base64
from collections.abc import Generator
from datetime import datetime, timezone
import os
import socket
import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import SecretDecryptionError, decrypt_signing_secret
from app.database import engine, get_db
from app.main import app
from app.models import DeliveryAttempt, Endpoint, Event, OutboxMessage
from app.services.endpoint_service import get_decrypted_signing_secret


@pytest.fixture()
def db_session() -> Generator[Session, None, None]:
    """Provide an isolated database session that rolls back after each test."""
    connection = engine.connect()
    transaction = connection.begin()
    session = Session(bind=connection)
    try:
        yield session
    finally:
        session.close()
        if transaction.is_active:
            transaction.rollback()
        connection.close()


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient, None, None]:
    """Provide a TestClient with get_db overridden to use the isolated test session."""

    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()


def _register_and_login(client: TestClient, email_prefix: str) -> dict[str, str]:
    email = f"{email_prefix}-{uuid.uuid4()}@relayops.dev"
    password = "StrongPassword123!"
    reg = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password},
    )
    assert reg.status_code == 201
    login = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_create_and_list_endpoints_and_signing_secret(
    client: TestClient,
    db_session: Session,
) -> None:
    """Creating an endpoint returns a one-time signing secret and stores only its keyed hash."""
    headers = _register_and_login(client, "owner")

    create_resp = client.post(
        "/api/v1/endpoints",
        json={
            "url": "https://hooks.example.com/relayops",
            "description": "Billing webhook",
            "is_active": True,
        },
        headers=headers,
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    assert created["url"] == "https://hooks.example.com/relayops"
    assert created["description"] == "Billing webhook"
    assert created["is_active"] is True
    assert created["signing_secret"].startswith("whsec_")
    for hidden_field in (
        "signing_secret_hash",
        "signing_secret_ciphertext",
        "signing_secret_nonce",
        "signing_secret_key_version",
    ):
        assert hidden_field not in created

    endpoint_row = db_session.execute(
        select(Endpoint).where(Endpoint.id == uuid.UUID(created["id"]))
    ).scalar_one()
    assert endpoint_row.signing_secret_ciphertext != created["signing_secret"]
    assert created["signing_secret"] not in endpoint_row.signing_secret_ciphertext
    assert endpoint_row.signing_secret_nonce
    assert endpoint_row.signing_secret_key_version == 1
    assert get_decrypted_signing_secret(endpoint_row) == created["signing_secret"]

    # Wrong encryption key or mismatched AAD must fail decryption
    wrong_key = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")
    with pytest.raises(SecretDecryptionError):
        decrypt_signing_secret(
            endpoint_row.signing_secret_ciphertext,
            endpoint_row.signing_secret_nonce,
            associated_data=str(endpoint_row.id).encode("utf-8"),
            key_b64=wrong_key,
        )
    with pytest.raises(SecretDecryptionError):
        decrypt_signing_secret(
            endpoint_row.signing_secret_ciphertext,
            endpoint_row.signing_secret_nonce,
            associated_data=str(uuid.uuid4()).encode("utf-8"),
        )

    list_resp = client.get("/api/v1/endpoints", headers=headers)
    assert list_resp.status_code == 200
    items = list_resp.json()
    assert len(items) == 1
    assert items[0]["id"] == created["id"]
    for hidden_field in (
        "signing_secret",
        "signing_secret_ciphertext",
        "signing_secret_nonce",
        "signing_secret_key_version",
    ):
        assert hidden_field not in items[0]


def test_get_update_activate_deactivate_and_delete_endpoint(
    client: TestClient,
) -> None:
    """Verify GET, PATCH (including activation/deactivation), and DELETE lifecycle."""
    headers = _register_and_login(client, "crud")

    create_resp = client.post(
        "/api/v1/endpoints",
        json={"url": "https://api.example.com/webhooks", "description": "Initial"},
        headers=headers,
    )
    assert create_resp.status_code == 201
    endpoint_id = create_resp.json()["id"]

    get_resp = client.get(f"/api/v1/endpoints/{endpoint_id}", headers=headers)
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == endpoint_id
    for hidden_field in (
        "signing_secret",
        "signing_secret_ciphertext",
        "signing_secret_nonce",
        "signing_secret_key_version",
    ):
        assert hidden_field not in get_resp.json()

    deactivate_resp = client.patch(
        f"/api/v1/endpoints/{endpoint_id}",
        json={"is_active": False, "description": "Paused"},
        headers=headers,
    )
    assert deactivate_resp.status_code == 200
    assert deactivate_resp.json()["is_active"] is False
    assert deactivate_resp.json()["description"] == "Paused"
    assert "signing_secret" not in deactivate_resp.json()
    assert "signing_secret_ciphertext" not in deactivate_resp.json()

    reactivate_resp = client.patch(
        f"/api/v1/endpoints/{endpoint_id}",
        json={"is_active": True, "url": "https://api.example.com/v2/webhooks"},
        headers=headers,
    )
    assert reactivate_resp.status_code == 200
    assert reactivate_resp.json()["is_active"] is True
    assert reactivate_resp.json()["url"] == "https://api.example.com/v2/webhooks"

    delete_resp = client.delete(f"/api/v1/endpoints/{endpoint_id}", headers=headers)
    assert delete_resp.status_code == 204

    after_delete = client.get(f"/api/v1/endpoints/{endpoint_id}", headers=headers)
    assert after_delete.status_code == 404


def test_rotate_signing_secret(client: TestClient, db_session: Session) -> None:
    """Rotating a signing secret replaces ciphertext/nonce and invalidates the previous one."""
    headers = _register_and_login(client, "rotate")

    create_resp = client.post(
        "/api/v1/endpoints",
        json={"url": "https://hooks.example.com/rotate"},
        headers=headers,
    )
    assert create_resp.status_code == 201
    endpoint_id = create_resp.json()["id"]
    old_secret = create_resp.json()["signing_secret"]

    endpoint_before = db_session.execute(
        select(Endpoint).where(Endpoint.id == uuid.UUID(endpoint_id))
    ).scalar_one()
    old_ciphertext = endpoint_before.signing_secret_ciphertext
    old_nonce = endpoint_before.signing_secret_nonce

    rotate_resp = client.post(
        f"/api/v1/endpoints/{endpoint_id}/rotate-secret",
        headers=headers,
    )
    assert rotate_resp.status_code == 200
    new_secret = rotate_resp.json()["signing_secret"]
    assert new_secret.startswith("whsec_")
    assert new_secret != old_secret

    db_session.expire_all()
    endpoint_after = db_session.execute(
        select(Endpoint).where(Endpoint.id == uuid.UUID(endpoint_id))
    ).scalar_one()
    assert endpoint_after.signing_secret_ciphertext != old_ciphertext
    assert endpoint_after.signing_secret_nonce != old_nonce
    decrypted = get_decrypted_signing_secret(endpoint_after)
    assert decrypted == new_secret
    assert decrypted != old_secret


def test_missing_and_invalid_authentication(client: TestClient) -> None:
    """Unauthenticated or invalid-token requests to endpoint routes return 401."""
    fake_id = str(uuid.uuid4())
    invalid_headers = {"Authorization": "Bearer invalid.jwt.token"}

    requests_to_check = [
        ("POST", "/api/v1/endpoints", {"url": "https://hooks.example.com/a"}),
        ("GET", "/api/v1/endpoints", None),
        ("GET", f"/api/v1/endpoints/{fake_id}", None),
        ("PATCH", f"/api/v1/endpoints/{fake_id}", {"is_active": False}),
        ("DELETE", f"/api/v1/endpoints/{fake_id}", None),
        ("POST", f"/api/v1/endpoints/{fake_id}/rotate-secret", None),
    ]

    for method, path, body in requests_to_check:
        no_auth = client.request(method, path, json=body)
        assert no_auth.status_code == 401

        bad_auth = client.request(method, path, json=body, headers=invalid_headers)
        assert bad_auth.status_code == 401


def test_cross_user_access_returns_consistent_404(client: TestClient) -> None:
    """User B cannot read, update, delete, or rotate User A's endpoint (returns 404)."""
    headers_a = _register_and_login(client, "user-a")
    headers_b = _register_and_login(client, "user-b")

    create_resp = client.post(
        "/api/v1/endpoints",
        json={"url": "https://hooks.example.com/private"},
        headers=headers_a,
    )
    assert create_resp.status_code == 201
    endpoint_id = create_resp.json()["id"]
    nonexistent_id = str(uuid.uuid4())

    # User B's list does not include User A's endpoint
    list_b = client.get("/api/v1/endpoints", headers=headers_b)
    assert list_b.status_code == 200
    assert list_b.json() == []

    # Cross-user and non-existent responses must be indistinguishable (404 "Endpoint not found")
    for target_id in (endpoint_id, nonexistent_id):
        get_resp = client.get(f"/api/v1/endpoints/{target_id}", headers=headers_b)
        assert get_resp.status_code == 404
        assert get_resp.json()["detail"] == "Endpoint not found"

        patch_resp = client.patch(
            f"/api/v1/endpoints/{target_id}",
            json={"is_active": False},
            headers=headers_b,
        )
        assert patch_resp.status_code == 404
        assert patch_resp.json()["detail"] == "Endpoint not found"

        del_resp = client.delete(f"/api/v1/endpoints/{target_id}", headers=headers_b)
        assert del_resp.status_code == 404
        assert del_resp.json()["detail"] == "Endpoint not found"

        rot_resp = client.post(
            f"/api/v1/endpoints/{target_id}/rotate-secret",
            headers=headers_b,
        )
        assert rot_resp.status_code == 404
        assert rot_resp.json()["detail"] == "Endpoint not found"


def test_endpoint_soft_delete_preserves_events_and_delivery_history(
    client: TestClient,
    db_session: Session,
) -> None:
    headers = _register_and_login(client, "soft-delete")
    create = client.post(
        "/api/v1/endpoints",
        json={"url": "https://hooks.example.com/soft-delete"},
        headers=headers,
    )
    endpoint_id = uuid.UUID(create.json()["id"])
    event = Event(
        endpoint_id=endpoint_id,
        event_type="history.test",
        payload={"preserve": True},
    )
    db_session.add(event)
    db_session.flush()
    outbox_message = OutboxMessage(event_id=event.id)
    db_session.add(outbox_message)
    attempt = DeliveryAttempt(
        event_id=event.id,
        attempt_number=1,
        outcome="legacy",
        completed_at=datetime.now(timezone.utc),
        response_status=503,
    )
    db_session.add(attempt)
    db_session.flush()

    deleted = client.delete(f"/api/v1/endpoints/{endpoint_id}", headers=headers)
    assert deleted.status_code == 204
    stored_endpoint = db_session.get(Endpoint, endpoint_id)
    assert stored_endpoint is not None
    assert stored_endpoint.deleted_at is not None
    assert stored_endpoint.is_active is False
    assert db_session.get(Event, event.id) is not None
    assert db_session.get(OutboxMessage, outbox_message.id) is not None
    assert db_session.get(OutboxMessage, outbox_message.id).status == "pending"
    assert db_session.get(DeliveryAttempt, attempt.id) is not None
    assert client.get("/api/v1/endpoints", headers=headers).json() == []
    assert client.post(
        f"/api/v1/endpoints/{endpoint_id}/events",
        json={"event_type": "after.delete", "payload": {}},
        headers=headers,
    ).status_code == 404


@pytest.mark.parametrize(
    "invalid_url",
    [
        "ftp://example.com/webhook",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "not-a-url",
        "https://user:pass@example.com/webhook",
        "http://localhost:8000/webhook",
        "https://sub.localhost/webhook",
        "http://service.internal/webhook",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://127.0.0.1:8080/webhook",
        "http://10.0.0.5/webhook",
        "http://172.16.0.10/webhook",
        "http://192.168.1.1/webhook",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8000/webhook",
    ],
)
def test_reject_invalid_and_internal_urls(
    client: TestClient,
    invalid_url: str,
) -> None:
    """Unsupported schemes, credentials, localhost, and private IPs are rejected with 422."""
    headers = _register_and_login(client, "ssrf")
    resp = client.post(
        "/api/v1/endpoints",
        json={"url": invalid_url},
        headers=headers,
    )
    assert resp.status_code == 422


def test_reject_domain_resolving_to_private_ip(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Domains that resolve to private/loopback IPs at validation time are rejected."""
    headers = _register_and_login(client, "dns-ssrf")

    def _mock_getaddrinfo(*_args, **_kwargs):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", _mock_getaddrinfo)

    resp = client.post(
        "/api/v1/endpoints",
        json={"url": "https://rebind.example.com/webhook"},
        headers=headers,
    )
    assert resp.status_code == 422
