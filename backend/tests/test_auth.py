from collections.abc import Generator
from datetime import timedelta
import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import create_access_token, verify_password
from app.database import engine, get_db
from app.main import app
from app.models import User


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


def test_register_user_success(client: TestClient, db_session: Session) -> None:
    """Registering a new user returns 201, hides password_hash, and stores bcrypt hash."""
    email = f"Alice-{uuid.uuid4()}@Example.COM"
    password = "StrongPassword123!"

    response = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password},
    )
    assert response.status_code == 201
    data = response.json()
    assert data["email"] == email.lower()
    assert "id" in data
    assert "created_at" in data
    assert "password_hash" not in data
    assert "password" not in data

    user = db_session.execute(
        select(User).where(User.email == email.lower())
    ).scalar_one()
    assert user.password_hash != password
    assert verify_password(password, user.password_hash) is True


def test_register_duplicate_email_returns_409(client: TestClient) -> None:
    """Registering the same email (case-insensitive) returns 409 Conflict."""
    email = f"dup-{uuid.uuid4()}@relayops.dev"
    payload = {"email": email, "password": "StrongPassword123!"}

    first = client.post("/api/v1/auth/register", json=payload)
    assert first.status_code == 201

    second = client.post(
        "/api/v1/auth/register",
        json={"email": email.upper(), "password": "AnotherPassword123!"},
    )
    assert second.status_code == 409
    assert second.json()["detail"] == "Email is already registered"


def test_register_validation_errors(client: TestClient) -> None:
    """Invalid email or short password returns 422 Unprocessable Entity."""
    bad_email = client.post(
        "/api/v1/auth/register",
        json={"email": "not-an-email", "password": "StrongPassword123!"},
    )
    assert bad_email.status_code == 422

    short_pw = client.post(
        "/api/v1/auth/register",
        json={"email": "valid@relayops.dev", "password": "short"},
    )
    assert short_pw.status_code == 422


def test_login_success_and_me_endpoint(client: TestClient) -> None:
    """Logging in returns a valid JWT that grants access to /api/v1/auth/me."""
    email = f"login-{uuid.uuid4()}@relayops.dev"
    password = "StrongPassword123!"

    reg_resp = client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": password},
    )
    assert reg_resp.status_code == 201
    user_id = reg_resp.json()["id"]

    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert login_resp.status_code == 200
    token_data = login_resp.json()
    assert token_data["token_type"] == "bearer"
    assert isinstance(token_data["access_token"], str) and len(token_data["access_token"]) > 20

    me_resp = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token_data['access_token']}"},
    )
    assert me_resp.status_code == 200
    me_data = me_resp.json()
    assert me_data["id"] == user_id
    assert me_data["email"] == email
    assert "password_hash" not in me_data


def test_login_invalid_credentials(client: TestClient) -> None:
    """Wrong password or unknown email returns 401 Unauthorized."""
    email = f"invalid-{uuid.uuid4()}@relayops.dev"
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "password": "CorrectPassword123!"},
    )

    wrong_pw = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "WrongPassword123!"},
    )
    assert wrong_pw.status_code == 401

    unknown_email = client.post(
        "/api/v1/auth/login",
        json={"email": f"missing-{uuid.uuid4()}@relayops.dev", "password": "SomePassword123!"},
    )
    assert unknown_email.status_code == 401


def test_auth_me_requires_valid_non_expired_token(client: TestClient) -> None:
    """Missing, invalid, expired, or unknown-user tokens return 401 Unauthorized."""
    missing = client.get("/api/v1/auth/me")
    assert missing.status_code == 401

    invalid = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer not.a.valid.jwt"},
    )
    assert invalid.status_code == 401

    expired_token = create_access_token(
        subject=str(uuid.uuid4()),
        expires_delta=timedelta(seconds=-10),
    )
    expired = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {expired_token}"},
    )
    assert expired.status_code == 401
    assert expired.json()["detail"] == "Token has expired"

    unknown_user_token = create_access_token(subject=str(uuid.uuid4()))
    unknown_user = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {unknown_user_token}"},
    )
    assert unknown_user.status_code == 401
