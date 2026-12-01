"""PostgreSQL outbox polling and Celery broker publication."""

from collections.abc import Callable, Collection
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging
import signal
import socket
from threading import Event
import uuid

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database import SessionLocal
from app.models import Event as StoredEvent
from app.models import Endpoint, OutboxMessage
from app.worker.celery_app import EVENT_QUEUE, celery_app

logger = logging.getLogger(__name__)
TASK_NAME = "app.worker.tasks.process_event"


@dataclass(frozen=True)
class OutboxClaim:
    id: uuid.UUID
    event_id: uuid.UUID
    claim_token: uuid.UUID
    publish_attempts: int


def claim_batch(
    session_factory: Callable[[], Session] = SessionLocal,
    *,
    dispatcher_id: str | None = None,
    limit: int | None = None,
    lease_seconds: int | None = None,
    now: datetime | None = None,
    event_ids: Collection[uuid.UUID] | None = None,
) -> list[OutboxClaim]:
    """Claim eligible outbox rows in a short SKIP LOCKED transaction.

    ``event_ids`` optionally scopes a batch, which is useful for targeted
    maintenance and isolated PostgreSQL concurrency tests.
    """
    now = now or datetime.now(timezone.utc)
    dispatcher_id = dispatcher_id or f"{socket.gethostname()}:{uuid.uuid4()}"
    limit = limit or settings.OUTBOX_BATCH_SIZE
    lease_seconds = lease_seconds or settings.OUTBOX_CLAIM_LEASE_SECONDS
    claims: list[OutboxClaim] = []
    with session_factory() as session:
        with session.begin():
            eligible = or_(
                and_(
                    OutboxMessage.status == "pending",
                    or_(OutboxMessage.next_attempt_at.is_(None), OutboxMessage.next_attempt_at <= now),
                ),
                and_(
                    OutboxMessage.status == "processing",
                    OutboxMessage.lease_expires_at <= now,
                ),
            )
            statement = select(OutboxMessage).where(eligible)
            if event_ids is not None:
                if not event_ids:
                    return []
                statement = statement.where(OutboxMessage.event_id.in_(event_ids))
            rows = session.execute(
                statement
                .order_by(OutboxMessage.next_attempt_at.asc().nullsfirst(), OutboxMessage.created_at)
                .limit(limit)
                .with_for_update(skip_locked=True)
            ).scalars().all()
            for row in rows:
                token = uuid.uuid4()
                row.status = "processing"
                row.claim_token = token
                row.claimed_by = dispatcher_id
                row.lease_expires_at = now + timedelta(seconds=lease_seconds)
                row.publish_attempts += 1
                claims.append(OutboxClaim(row.id, row.event_id, token, row.publish_attempts))
    return claims


def _publish_event(event_id: uuid.UUID) -> None:
    """Publish only the durable event identifier; database state remains authoritative."""
    celery_app.send_task(
        TASK_NAME,
        args=[str(event_id)],
        task_id=str(event_id),
        queue=EVENT_QUEUE,
        routing_key=EVENT_QUEUE,
    )


def _error_summary(exc: Exception) -> str:
    # Do not persist exception strings: broker URLs and credentials can appear there.
    return f"{type(exc).__name__}: broker publish failed"[:500]


def _retry_delay(attempt: int) -> int:
    exponent = min(max(attempt - 1, 0), 30)
    return min(
        settings.OUTBOX_RETRY_BASE_SECONDS * (2**exponent),
        settings.OUTBOX_RETRY_MAX_SECONDS,
    )


def finalize_publish(
    claim: OutboxClaim,
    *,
    succeeded: bool,
    error: Exception | None = None,
    session_factory: Callable[[], Session] = SessionLocal,
    now: datetime | None = None,
) -> bool:
    """Complete or reschedule only if this dispatcher still owns the claim."""
    now = now or datetime.now(timezone.utc)
    with session_factory() as session:
        with session.begin():
            row = session.execute(
                select(OutboxMessage)
                .where(
                    OutboxMessage.id == claim.id,
                    OutboxMessage.status == "processing",
                    OutboxMessage.claim_token == claim.claim_token,
                )
                .with_for_update()
            ).scalar_one_or_none()
            if row is None:
                return False
            row.claim_token = None
            row.claimed_by = None
            row.lease_expires_at = None
            if succeeded:
                row.status = "published"
                row.published_at = now
                row.next_attempt_at = None
                row.last_error = None
            else:
                row.status = "pending"
                row.published_at = None
                row.next_attempt_at = now + timedelta(seconds=_retry_delay(row.publish_attempts))
                row.last_error = _error_summary(error or RuntimeError("publish failed"))
    return True


def recover_unconsumed_messages(
    session_factory: Callable[[], Session] = SessionLocal,
    *,
    now: datetime | None = None,
    grace_seconds: int | None = None,
    limit: int | None = None,
    event_ids: Collection[uuid.UUID] | None = None,
) -> int:
    """Requeue stale messages whose event work has not reached a durable next state.

    Event rows are locked before their outbox rows to match delivery lifecycle
    lock ordering. The outbox row is rechecked after its lock is acquired so a
    dispatcher claim that started concurrently is never reset.
    """
    now = now or datetime.now(timezone.utc)
    grace_seconds = grace_seconds or settings.OUTBOX_RECONCILE_AFTER_SECONDS
    limit = limit or settings.OUTBOX_BATCH_SIZE
    cutoff = now - timedelta(seconds=grace_seconds)
    count = 0
    with session_factory() as session:
        with session.begin():
            if event_ids is not None and not event_ids:
                return 0
            stale_event = or_(
                and_(
                    StoredEvent.status == "pending",
                    OutboxMessage.status == "published",
                    OutboxMessage.published_at <= cutoff,
                    or_(Endpoint.is_active.is_(True), Endpoint.deleted_at.is_not(None)),
                ),
                and_(
                    StoredEvent.status == "ready_for_delivery",
                    OutboxMessage.status == "published",
                    OutboxMessage.published_at <= cutoff,
                    or_(Endpoint.is_active.is_(True), Endpoint.deleted_at.is_not(None)),
                ),
                and_(
                    StoredEvent.status == "processing",
                    StoredEvent.processing_lease_until <= now,
                    or_(
                        OutboxMessage.status != "processing",
                        OutboxMessage.lease_expires_at <= now,
                    ),
                ),
            )
            statement = (
                select(StoredEvent)
                .join(OutboxMessage, OutboxMessage.event_id == StoredEvent.id)
                .join(Endpoint, Endpoint.id == StoredEvent.endpoint_id)
                .where(
                    stale_event,
                    or_(
                        OutboxMessage.next_attempt_at.is_(None),
                        OutboxMessage.next_attempt_at <= now,
                    ),
                )
                .order_by(OutboxMessage.created_at)
                .limit(limit)
            )
            if event_ids is not None:
                statement = statement.where(OutboxMessage.event_id.in_(event_ids))
            events = session.execute(
                statement.with_for_update(of=StoredEvent, skip_locked=True)
            ).scalars().all()
            for event in events:
                # Keep a fixed lock order (event then outbox) with retry/recovery
                # lifecycle transactions. A dispatcher may claim the outbox row
                # between candidate selection and this lock, so recheck every
                # predicate while both relevant rows are protected.
                outbox = session.execute(
                    select(OutboxMessage)
                    .where(OutboxMessage.event_id == event.id)
                    .with_for_update()
                ).scalar_one_or_none()
                if outbox is None:
                    continue
                is_stale_pending = (
                    event.status == "pending"
                    and outbox.status == "published"
                    and outbox.published_at is not None
                    and outbox.published_at <= cutoff
                )
                is_stale_ready = (
                    event.status == "ready_for_delivery"
                    and outbox.status == "published"
                    and outbox.published_at is not None
                    and outbox.published_at <= cutoff
                )
                is_stale_processing = (
                    event.status == "processing"
                    and event.processing_lease_until is not None
                    and event.processing_lease_until <= now
                    and (
                        outbox.status != "processing"
                        or (
                            outbox.lease_expires_at is not None
                            and outbox.lease_expires_at <= now
                        )
                    )
                )
                due = outbox.next_attempt_at is None or outbox.next_attempt_at <= now
                if not due or not (is_stale_pending or is_stale_ready or is_stale_processing):
                    continue

                if event.status == "processing":
                    event.status = "pending"
                    event.processing_token = None
                    event.processing_started_at = None
                    event.processing_lease_until = None
                outbox.status = "pending"
                # Preserve an existing due timestamp. In particular, never turn
                # a future retry schedule into an immediately publishable row.
                if outbox.next_attempt_at is None:
                    outbox.next_attempt_at = now
                outbox.published_at = None
                outbox.claim_token = None
                outbox.claimed_by = None
                outbox.lease_expires_at = None
                count += 1
    return count


def dispatch_once(
    *,
    session_factory: Callable[[], Session] = SessionLocal,
    publish: Callable[[uuid.UUID], None] = _publish_event,
    recover_deliveries: Callable[..., int] | None = None,
) -> int:
    """Recover delivery/event work, rediscover lost tasks, then publish due rows."""
    if recover_deliveries is None:
        from app.services.delivery_service import recover_expired_deliveries

        recover_deliveries = recover_expired_deliveries
    recover_deliveries(session_factory)
    recover_unconsumed_messages(session_factory)
    claims = claim_batch(session_factory)
    for claim in claims:
        try:
            publish(claim.event_id)
        except Exception as exc:  # broker outages must leave durable retryable state
            finalize_publish(claim, succeeded=False, error=exc, session_factory=session_factory)
            logger.warning("Outbox publish failed for event %s (%s)", claim.event_id, type(exc).__name__)
        else:
            finalize_publish(claim, succeeded=True, session_factory=session_factory)
    return len(claims)


def run_forever(stop_event: Event | None = None) -> None:
    """Poll forever; deploy as a dedicated process, separate from FastAPI/Celery."""
    stop_event = stop_event or Event()
    while not stop_event.is_set():
        try:
            processed = dispatch_once()
        except Exception as exc:
            # Keep connection strings and exception-provided URLs out of logs.
            logger.error(
                "Outbox dispatcher iteration failed (error_type=%s)",
                type(exc).__name__,
            )
            processed = 0
        if processed == 0:
            stop_event.wait(settings.OUTBOX_POLL_INTERVAL_SECONDS)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    shutdown = Event()
    signal.signal(signal.SIGINT, lambda *_args: shutdown.set())
    signal.signal(signal.SIGTERM, lambda *_args: shutdown.set())
    run_forever(shutdown)
