"""Idempotent database lifecycle for accepted event tasks."""

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database import SessionLocal
from app.models import Event


def claim_event(
    event_id: uuid.UUID,
    session_factory: Callable[[], Session] = SessionLocal,
    *,
    now: datetime | None = None,
    lease_seconds: int | None = None,
) -> uuid.UUID | None:
    """Claim pending or stale work; return None for active or completed duplicates."""
    now = now or datetime.now(timezone.utc)
    lease_seconds = lease_seconds or settings.EVENT_PROCESSING_LEASE_SECONDS
    token = uuid.uuid4()
    with session_factory() as session:
        with session.begin():
            event = session.execute(
                select(Event).where(Event.id == event_id).with_for_update()
            ).scalar_one_or_none()
            if event is None or event.status == "ready_for_delivery":
                return None
            if event.status == "processing" and event.processing_lease_until and event.processing_lease_until > now:
                return None
            if event.status not in {"pending", "processing"}:
                return None
            event.status = "processing"
            event.processing_token = token
            event.processing_started_at = now
            event.processing_lease_until = now + timedelta(seconds=lease_seconds)
    return token


def complete_event(
    event_id: uuid.UUID,
    claim_token: uuid.UUID,
    session_factory: Callable[[], Session] = SessionLocal,
    *,
    now: datetime | None = None,
) -> bool:
    """Durably hand off to the future delivery stage if the lease is still owned."""
    now = now or datetime.now(timezone.utc)
    with session_factory() as session:
        with session.begin():
            event = session.execute(
                select(Event).where(Event.id == event_id).with_for_update()
            ).scalar_one_or_none()
            if event is None:
                return False
            if event.status == "ready_for_delivery":
                return True
            if event.status != "processing" or event.processing_token != claim_token:
                return False
            event.status = "ready_for_delivery"
            event.ready_at = now
            event.processing_token = None
            event.processing_started_at = None
            event.processing_lease_until = None
    return True
