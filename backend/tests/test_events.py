from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import engine, get_db
from app.core.security import encrypt_signing_secret, generate_signing_secret
from app.main import app
from app.models import Endpoint, Event, OutboxMessage, User
from app.schemas.event import EventCreateRequest
from app.services.event_service import ingest_event


@pytest.fixture()
def db_session() -> Generator[Session, None, None]:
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
    def override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()


def _login(client: TestClient, suffix: str) -> dict[str, str]:
    email = f"events-{suffix}-{uuid.uuid4()}@relayops.dev"
    password = "StrongPassword123!"
    assert client.post("/api/v1/auth/register", json={"email": email, "password": password}).status_code == 201
    response = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def _create_endpoint(client: TestClient, headers: dict[str, str], *, active: bool = True) -> str:
    response = client.post(
        "/api/v1/endpoints",
        json={"url": "https://hooks.example.com/events", "is_active": active},
        headers=headers,
    )
    assert response.status_code == 201
    return response.json()["id"]


def test_ingestion_persists_pending_event_and_returns_public_receipt(
    client: TestClient, db_session: Session
) -> None:
    headers = _login(client, "create")
    endpoint_id = _create_endpoint(client, headers)
    body = {
        "event_type": "payment.completed",
        "payload": {"payment_id": "pay_123", "details": {"amount": 1500, "currency": "INR"}},
    }
    response = client.post(
        f"/api/v1/endpoints/{endpoint_id}/events",
        json=body,
        headers={**headers, "Content-Type": "application/json"},
    )
    assert response.status_code == 202
    receipt = response.json()
    assert set(receipt) == {"id", "endpoint_id", "event_type", "status", "created_at"}
    assert receipt["endpoint_id"] == endpoint_id
    assert receipt["event_type"] == body["event_type"]
    assert receipt["status"] == "pending"
    row = db_session.execute(select(Event).where(Event.id == uuid.UUID(receipt["id"]))).scalar_one()
    assert row.endpoint_id == uuid.UUID(endpoint_id)
    assert row.payload == body["payload"]
    assert row.status == "pending"
    outbox = db_session.execute(
        select(OutboxMessage).where(OutboxMessage.event_id == row.id)
    ).scalar_one()
    assert outbox.status == "pending"


def test_idempotency_replays_conflicts_and_is_endpoint_scoped(client: TestClient) -> None:
    headers = _login(client, "idem")
    endpoint_a = _create_endpoint(client, headers)
    endpoint_b = _create_endpoint(client, headers)
    body = {"event_type": "payment.completed", "payload": {"payment_id": "p1"}}
    first = client.post(f"/api/v1/endpoints/{endpoint_a}/events", json=body, headers={**headers, "Idempotency-Key": "key-1"})
    second = client.post(
        f"/api/v1/endpoints/{endpoint_a}/events",
        json={"payload": {"payment_id": "p1"}, "event_type": "payment.completed"},
        headers={**headers, "Idempotency-Key": "key-1"},
    )
    conflict = client.post(
        f"/api/v1/endpoints/{endpoint_a}/events",
        json={**body, "payload": {"payment_id": "different"}},
        headers={**headers, "Idempotency-Key": "key-1"},
    )
    other_endpoint = client.post(f"/api/v1/endpoints/{endpoint_b}/events", json=body, headers={**headers, "Idempotency-Key": "key-1"})
    assert first.status_code == second.status_code == other_endpoint.status_code == 202
    assert first.json()["id"] == second.json()["id"]
    assert conflict.status_code == 409
    assert other_endpoint.json()["id"] != first.json()["id"]
    unkeyed_a = client.post(f"/api/v1/endpoints/{endpoint_a}/events", json=body, headers=headers)
    unkeyed_b = client.post(f"/api/v1/endpoints/{endpoint_a}/events", json=body, headers=headers)
    assert unkeyed_a.status_code == unkeyed_b.status_code == 202
    assert unkeyed_a.json()["id"] != unkeyed_b.json()["id"]


def test_concurrent_duplicate_requests_create_one_event() -> None:
    endpoint_id = uuid.uuid4()
    with Session(engine) as setup_session:
        user = User(
            email=f"race-{uuid.uuid4()}@relayops.dev",
            password_hash="$2b$12$examplehashedpasswordvalue000000000000000000000000",
        )
        setup_session.add(user)
        setup_session.flush()
        ciphertext, nonce = encrypt_signing_secret(
            generate_signing_secret(), associated_data=str(endpoint_id).encode("utf-8")
        )
        endpoint = Endpoint(
            id=endpoint_id,
            user_id=user.id,
            url="https://hooks.example.com/race",
            signing_secret_ciphertext=ciphertext,
            signing_secret_nonce=nonce,
        )
        setup_session.add(endpoint)
        setup_session.commit()
        user_id = user.id

    start = Barrier(2)
    payload = EventCreateRequest(event_type="race.test", payload={"sequence": 1})

    def submit() -> uuid.UUID:
        with Session(engine) as session:
            start.wait(timeout=5)
            event = ingest_event(
                session,
                User(id=user_id),
                endpoint_id,
                payload,
                "concurrent-key",
            )
            return event.id

    with ThreadPoolExecutor(max_workers=2) as pool:
        event_ids = list(pool.map(lambda _index: submit(), range(2)))
    assert event_ids[0] == event_ids[1]
    with Session(engine) as verify_session:
        matches = verify_session.execute(
            select(Event).where(
                Event.endpoint_id == endpoint_id,
                Event.idempotency_key == "concurrent-key",
            )
        ).scalars().all()
    assert len(matches) == 1
    with Session(engine) as cleanup_session:
        cleanup_session.delete(cleanup_session.get(User, user_id))
        cleanup_session.commit()


def test_auth_ownership_and_inactive_endpoint(client: TestClient) -> None:
    owner = _login(client, "owner")
    other = _login(client, "other")
    endpoint_id = _create_endpoint(client, owner)
    inactive_id = _create_endpoint(client, owner, active=False)
    body = {"event_type": "test.event", "payload": {}}
    assert client.post(f"/api/v1/endpoints/{endpoint_id}/events", json=body).status_code == 401
    assert client.post(f"/api/v1/endpoints/{endpoint_id}/events", json=body, headers={"Authorization": "Bearer bad"}).status_code == 401
    assert client.post(f"/api/v1/endpoints/{uuid.uuid4()}/events", json=body, headers=owner).status_code == 404
    assert client.post(f"/api/v1/endpoints/{endpoint_id}/events", json=body, headers=other).status_code == 404
    assert client.post(f"/api/v1/endpoints/{inactive_id}/events", json=body, headers=owner).status_code == 409


@pytest.mark.parametrize(
    "body",
    [
        {"event_type": " ", "payload": {}},
        {"event_type": "x" * 256, "payload": {}},
        {"event_type": "test.event"},
        {"event_type": "test.event", "payload": []},
        [],
        None,
    ],
)
def test_invalid_event_shapes_return_422(client: TestClient, body) -> None:
    headers = _login(client, "invalid")
    endpoint_id = _create_endpoint(client, headers)
    response = client.post(
        f"/api/v1/endpoints/{endpoint_id}/events",
        **({"content": b"null"} if body is None else {"json": body}),
        headers={**headers, "Content-Type": "application/json"},
    )
    assert response.status_code == 422


def test_malformed_json_and_oversized_body(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    headers = _login(client, "size")
    endpoint_id = _create_endpoint(client, headers)
    url = f"/api/v1/endpoints/{endpoint_id}/events"
    malformed = client.post(url, content=b"{bad json", headers={**headers, "Content-Type": "application/json"})
    assert malformed.status_code == 400
    nonstandard_json = client.post(url, content=b"NaN", headers={**headers, "Content-Type": "application/json"})
    assert nonstandard_json.status_code == 400
    monkeypatch.setattr("app.api.routes.events.settings.MAX_EVENT_PAYLOAD_BYTES", 32)
    oversized = client.post(url, content=b" " * 33, headers={**headers, "Content-Type": "application/json"})
    assert oversized.status_code == 413


def test_event_idempotency_database_constraint() -> None:
    constraint = next(
        c for c in Event.__table__.constraints if c.name == "uq_events_endpoint_idempotency_key"
    )
    assert tuple(column.name for column in constraint.columns) == ("endpoint_id", "idempotency_key")

