import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import (
    decrypt_signing_secret,
    encrypt_signing_secret,
    generate_signing_secret,
)
from app.models import Endpoint, User
from app.schemas.endpoint import EndpointCreateRequest, EndpointUpdateRequest


class EndpointNotFoundError(Exception):
    """Raised when an endpoint does not exist or is not owned by the user."""


def create_endpoint(
    db: Session,
    user: User,
    payload: EndpointCreateRequest,
) -> tuple[Endpoint, str]:
    """Create a webhook endpoint for the given user and return (endpoint, raw_secret)."""
    endpoint_id = uuid.uuid4()
    raw_secret = generate_signing_secret()
    ciphertext, nonce = encrypt_signing_secret(
        raw_secret,
        associated_data=str(endpoint_id).encode("utf-8"),
    )
    endpoint = Endpoint(
        id=endpoint_id,
        user_id=user.id,
        url=payload.url,
        description=payload.description,
        is_active=payload.is_active,
        signing_secret_ciphertext=ciphertext,
        signing_secret_nonce=nonce,
        signing_secret_key_version=1,
    )
    db.add(endpoint)
    db.commit()
    db.refresh(endpoint)
    return endpoint, raw_secret


def list_endpoints(db: Session, user: User) -> list[Endpoint]:
    """List all webhook endpoints belonging to the authenticated user."""
    stmt = (
        select(Endpoint)
        .where(Endpoint.user_id == user.id, Endpoint.deleted_at.is_(None))
        .order_by(Endpoint.created_at.desc())
    )
    return list(db.execute(stmt).scalars().all())


def get_endpoint(
    db: Session,
    user: User,
    endpoint_id: uuid.UUID,
) -> Endpoint:
    """Fetch a single endpoint owned by the user, or raise EndpointNotFoundError."""
    stmt = select(Endpoint).where(
        Endpoint.id == endpoint_id,
        Endpoint.user_id == user.id,
        Endpoint.deleted_at.is_(None),
    )
    endpoint = db.execute(stmt).scalar_one_or_none()
    if endpoint is None:
        raise EndpointNotFoundError("Endpoint not found")
    return endpoint


def update_endpoint(
    db: Session,
    user: User,
    endpoint_id: uuid.UUID,
    payload: EndpointUpdateRequest,
) -> Endpoint:
    """Partially update an endpoint owned by the user."""
    endpoint = get_endpoint(db, user, endpoint_id)
    updates = payload.model_dump(exclude_unset=True)
    for field, value in updates.items():
        setattr(endpoint, field, value)

    db.commit()
    db.refresh(endpoint)
    return endpoint


def delete_endpoint(
    db: Session,
    user: User,
    endpoint_id: uuid.UUID,
) -> None:
    """Delete an endpoint owned by the user."""
    endpoint = get_endpoint(db, user, endpoint_id)
    from datetime import datetime, timezone

    endpoint.deleted_at = datetime.now(timezone.utc)
    endpoint.is_active = False
    db.commit()


def rotate_endpoint_secret(
    db: Session,
    user: User,
    endpoint_id: uuid.UUID,
) -> tuple[Endpoint, str]:
    """Generate a new signing secret for an owned endpoint and store its encrypted value."""
    endpoint = get_endpoint(db, user, endpoint_id)
    raw_secret = generate_signing_secret()
    ciphertext, nonce = encrypt_signing_secret(
        raw_secret,
        associated_data=str(endpoint.id).encode("utf-8"),
    )
    endpoint.signing_secret_ciphertext = ciphertext
    endpoint.signing_secret_nonce = nonce
    endpoint.signing_secret_key_version = 1
    db.commit()
    db.refresh(endpoint)
    return endpoint, raw_secret


def get_decrypted_signing_secret(endpoint: Endpoint) -> str:
    """Decrypt the endpoint signing secret for outgoing webhook signature calculation."""
    return decrypt_signing_secret(
        endpoint.signing_secret_ciphertext,
        endpoint.signing_secret_nonce,
        associated_data=str(endpoint.id).encode("utf-8"),
    )
