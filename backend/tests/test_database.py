from collections.abc import Generator
from datetime import datetime, timezone
import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.security import encrypt_signing_secret, generate_signing_secret
from app.database import SessionLocal, check_db_connection, engine, get_db
from app.main import app
from app.models import DeliveryAttempt, Endpoint, Event, User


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


def test_database_connectivity() -> None:
    """Verify PostgreSQL connectivity via check_db_connection and raw SELECT 1."""
    connected, error = check_db_connection()
    assert connected is True
    assert error is None

    with engine.connect() as conn:
        result = conn.execute(text("SELECT 1")).scalar_one()
        assert result == 1


def test_session_creation_and_get_db() -> None:
    """Verify SessionLocal and FastAPI get_db dependency yield valid sessions."""
    session = SessionLocal()
    try:
        assert isinstance(session, Session)
        assert session.execute(text("SELECT 1")).scalar_one() == 1
    finally:
        session.close()

    gen = get_db()
    dep_session = next(gen)
    assert isinstance(dep_session, Session)
    assert dep_session.execute(text("SELECT 1")).scalar_one() == 1
    with pytest.raises(StopIteration):
        next(gen)


def test_migrations_applied_all_tables_exist() -> None:
    """Verify Alembic migrations created all expected tables."""
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    assert {
        "alembic_version",
        "users",
        "endpoints",
        "events",
        "outbox_messages",
        "delivery_attempts",
    }.issubset(tables)


def test_model_relationships_and_crud(db_session: Session) -> None:
    """Verify creating, querying, and relating User, Endpoint, Event, and DeliveryAttempt."""
    user = User(
        email=f"test-{uuid.uuid4()}@relayops.dev",
        password_hash="$2b$12$examplehashedpasswordvalue000000000000000000000000",
    )
    db_session.add(user)
    db_session.flush()

    ep_id = uuid.uuid4()
    ciphertext, nonce = encrypt_signing_secret(
        generate_signing_secret(),
        associated_data=str(ep_id).encode("utf-8"),
    )
    endpoint = Endpoint(
        id=ep_id,
        user_id=user.id,
        url="https://example.com/webhooks/relayops",
        description="Primary test webhook endpoint",
        is_active=True,
        signing_secret_ciphertext=ciphertext,
        signing_secret_nonce=nonce,
    )
    db_session.add(endpoint)
    db_session.flush()

    event = Event(
        endpoint_id=endpoint.id,
        event_type="invoice.paid",
        payload={"invoice_id": "inv_123", "amount": 4900, "currency": "usd"},
        status="pending",
    )
    db_session.add(event)
    db_session.flush()
    assert event.delivery_attempt_count == 0
    assert event.delivery_generation == 0
    assert event.next_attempt_at is None
    assert event.delivery_token is None
    assert event.delivery_lease_until is None
    assert event.delivered_at is None

    attempt = DeliveryAttempt(
        event_id=event.id,
        attempt_number=1,
        outcome="legacy",
        completed_at=datetime.now(timezone.utc),
        response_status=200,
        response_body='{"received": true}',
    )
    db_session.add(attempt)
    db_session.flush()
    assert attempt.outcome == "legacy"
    assert attempt.completed_at is not None
    assert attempt.duration_ms is None
    assert attempt.error_class is None
    assert attempt.error_summary is None

    duplicate_attempt = DeliveryAttempt(event_id=event.id, attempt_number=1)
    nested = db_session.begin_nested()
    db_session.add(duplicate_attempt)
    with pytest.raises(IntegrityError):
        db_session.flush()
    nested.rollback()

    # Verify forward and reverse relationships
    fetched_user = db_session.execute(select(User).where(User.id == user.id)).scalar_one()
    assert len(fetched_user.endpoints) == 1
    assert fetched_user.endpoints[0].id == endpoint.id

    fetched_endpoint = fetched_user.endpoints[0]
    assert fetched_endpoint.user.id == user.id
    assert len(fetched_endpoint.events) == 1
    assert fetched_endpoint.events[0].payload == {
        "invoice_id": "inv_123",
        "amount": 4900,
        "currency": "usd",
    }

    fetched_event = fetched_endpoint.events[0]
    assert fetched_event.endpoint.id == endpoint.id
    assert len(fetched_event.delivery_attempts) == 1
    assert fetched_event.delivery_attempts[0].attempt_number == 1
    assert fetched_event.delivery_attempts[0].event.id == event.id


def test_delivery_attempt_constraints(db_session: Session) -> None:
    """Verify check and unique constraints on delivery_attempts."""
    user = User(
        email=f"constraint-{uuid.uuid4()}@relayops.dev",
        password_hash="$2b$12$examplehashedpasswordvalue000000000000000000000000",
    )
    db_session.add(user)
    db_session.flush()

    ep_id = uuid.uuid4()
    ciphertext, nonce = encrypt_signing_secret(
        generate_signing_secret(),
        associated_data=str(ep_id).encode("utf-8"),
    )
    endpoint = Endpoint(
        id=ep_id,
        user_id=user.id,
        url="https://example.com/hook",
        signing_secret_ciphertext=ciphertext,
        signing_secret_nonce=nonce,
    )
    db_session.add(endpoint)
    db_session.flush()

    event = Event(
        endpoint_id=endpoint.id,
        event_type="order.created",
        payload={"order_id": "ord_1"},
    )
    db_session.add(event)
    db_session.flush()

    invalid_attempt = DeliveryAttempt(
        event_id=event.id,
        attempt_number=0,
        outcome="in_progress",
        response_status=500,
    )
    db_session.add(invalid_attempt)
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()


def test_event_delivery_lifecycle_states_and_claim_constraint(db_session: Session) -> None:
    user = User(
        email=f"lifecycle-{uuid.uuid4()}@relayops.dev",
        password_hash="$2b$12$examplehashedpasswordvalue000000000000000000000000",
    )
    db_session.add(user)
    db_session.flush()
    endpoint_id = uuid.uuid4()
    ciphertext, nonce = encrypt_signing_secret(
        generate_signing_secret(), associated_data=str(endpoint_id).encode("utf-8")
    )
    endpoint = Endpoint(
        id=endpoint_id,
        user_id=user.id,
        url="https://example.com/lifecycle",
        signing_secret_ciphertext=ciphertext,
        signing_secret_nonce=nonce,
    )
    db_session.add(endpoint)
    db_session.flush()
    event = Event(endpoint_id=endpoint.id, event_type="lifecycle.test", payload={})
    db_session.add(event)
    db_session.flush()

    for status in (
        "pending",
        "processing",
        "ready_for_delivery",
        "delivering",
        "retry_scheduled",
        "delivered",
        "failed_permanently",
    ):
        event.status = status
        if status == "processing":
            event.processing_token = uuid.uuid4()
            event.processing_started_at = datetime.now(timezone.utc)
            event.processing_lease_until = datetime.now(timezone.utc)
        else:
            event.processing_token = None
            event.processing_started_at = None
            event.processing_lease_until = None
        if status == "delivering":
            event.delivery_token = uuid.uuid4()
            event.delivery_lease_until = datetime.now(timezone.utc)
        else:
            event.delivery_token = None
            event.delivery_lease_until = None
        db_session.flush()

    event.status = "unknown_state"
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()


def test_root_and_health_endpoints() -> None:
    """Verify existing root and health endpoints remain intact and report DB status."""
    with TestClient(app) as client:
        root_resp = client.get("/")
        assert root_resp.status_code == 200
        assert root_resp.json() == {
            "message": "Welcome to RelayOps",
            "status": "running",
            "version": "1.0.0",
        }

        health_resp = client.get("/health")
        assert health_resp.status_code == 200
        health_data = health_resp.json()
        assert health_data["status"] == "healthy"
        assert health_data["service"] == "RelayOps API"
        assert health_data["database"] == "connected"
