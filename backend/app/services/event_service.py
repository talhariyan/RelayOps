import hashlib
import json
import uuid

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import Endpoint, Event, OutboxMessage, User
from app.schemas.event import EventCreateRequest


class EventEndpointNotFoundError(Exception):
    """The endpoint does not exist or is not owned by the caller."""


class InactiveEndpointError(Exception):
    """The endpoint is inactive and cannot accept events."""


class IdempotencyConflictError(Exception):
    """An idempotency key was previously used for different event data."""


def _canonical_request_hash(payload: EventCreateRequest) -> str:
    canonical = json.dumps(
        {"event_type": payload.event_type, "payload": payload.payload},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def ingest_event(
    db: Session,
    user: User,
    endpoint_id: uuid.UUID,
    payload: EventCreateRequest,
    idempotency_key: str | None,
) -> Event:
    """Persist one event; DB uniqueness arbitrates concurrent idempotent requests."""
    endpoint = db.execute(
        select(Endpoint).where(
            Endpoint.id == endpoint_id,
            Endpoint.user_id == user.id,
            Endpoint.deleted_at.is_(None),
        )
    ).scalar_one_or_none()
    if endpoint is None:
        raise EventEndpointNotFoundError("Endpoint not found")
    if not endpoint.is_active:
        raise InactiveEndpointError("Endpoint is inactive")

    request_hash = _canonical_request_hash(payload) if idempotency_key else None
    if idempotency_key:
        existing = db.execute(
            select(Event).where(
                Event.endpoint_id == endpoint_id,
                Event.idempotency_key == idempotency_key,
            )
        ).scalar_one_or_none()
        if existing is not None:
            if existing.request_hash != request_hash:
                raise IdempotencyConflictError("Idempotency key was used with different event data")
            return existing

    event = Event(
        endpoint_id=endpoint_id,
        event_type=payload.event_type,
        payload=payload.payload,
        status="pending",
        idempotency_key=idempotency_key,
        request_hash=request_hash,
    )
    try:
        db.add(event)
        db.flush()
        db.add(OutboxMessage(event_id=event.id))
        db.commit()
    except IntegrityError:
        db.rollback()
        if not idempotency_key:
            raise
        existing = db.execute(
            select(Event).where(
                Event.endpoint_id == endpoint_id,
                Event.idempotency_key == idempotency_key,
            )
        ).scalar_one_or_none()
        if existing is None:
            raise
        if existing.request_hash != request_hash:
            raise IdempotencyConflictError(
                "Idempotency key was used with different event data"
            )
        return existing
    db.refresh(event)
    return event
