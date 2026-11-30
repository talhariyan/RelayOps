"""Database-backed lifecycle for webhook delivery claims and outcomes.

This service deliberately performs no network or broker I/O. Event and attempt
state transitions commit atomically, and PostgreSQL time is used for eligibility
and lease comparisons.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
import math
import logging
import random
import uuid
from typing import Literal

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database import SessionLocal
from app.models import DeliveryAttempt, Endpoint, Event, OutboxMessage

DeliveryOutcome = Literal["succeeded", "retryable_failure", "permanent_failure"]
logger = logging.getLogger(__name__)
SAFE_ERROR_SUMMARIES: dict[str, str] = {
    "configuration_error": "Endpoint configuration is invalid",
    "connection_error": "Destination connection failed",
    "dns_error": "Destination name resolution failed",
    "http_4xx": "Destination returned a permanent client error",
    "http_5xx": "Destination returned a server error",
    "invalid_response": "Destination returned an invalid response",
    "tls_error": "Destination TLS verification failed",
    "timeout": "Destination request timed out",
    "unknown": "Delivery failed for an unknown reason",
    "worker_lost": "Delivery worker lease expired; remote outcome is unknown",
}


class DeliveryConsistencyError(Exception):
    """A single event has inconsistent delivery state that must be investigated."""

    def __init__(self, classification: str) -> None:
        super().__init__(classification)
        self.classification = classification


@dataclass(frozen=True)
class DeliveryClaim:
    """Fenced ownership details returned after a durable claim commits."""

    event_id: uuid.UUID
    attempt_id: uuid.UUID
    attempt_number: int
    delivery_token: uuid.UUID
    delivery_generation: int
    lease_until: datetime


@dataclass(frozen=True)
class DeliveryResult:
    """Normalized outcome supplied by a future HTTP delivery adapter."""

    outcome: DeliveryOutcome
    duration_ms: int
    response_status: int | None = None
    error_class: str | None = None
    retry_after_seconds: float | None = None


def _database_now(session: Session) -> datetime:
    """Read PostgreSQL wall-clock time after locks have been acquired."""
    value = session.execute(select(func.clock_timestamp())).scalar_one()
    if value.tzinfo is None:
        raise RuntimeError("PostgreSQL returned a timezone-naive timestamp")
    return value


def _retry_delay_seconds(
    attempt_number: int,
    *,
    base_seconds: int,
    max_seconds: int,
    uniform: Callable[[float, float], float],
    retry_after_seconds: float | None = None,
) -> float:
    exponent = min(max(attempt_number - 1, 0), 30)
    cap = min(max_seconds, base_seconds * (2**exponent))
    jitter = min(max(uniform(0.0, float(cap)), 0.0), float(cap))
    if retry_after_seconds is None:
        return jitter
    clamped_retry_after = min(max(retry_after_seconds, 0.0), float(max_seconds))
    # Stage 5A policy: never retry earlier than Retry-After, while retaining
    # full-jitter backoff and respecting the configured absolute maximum.
    return min(max(clamped_retry_after, jitter), float(max_seconds))


def _safe_summary(error_class: str | None) -> str | None:
    """Map a reviewed error class to fixed text; never persist caller-provided text."""
    if error_class is None:
        return None
    return SAFE_ERROR_SUMMARIES.get(error_class)


def _reset_outbox_for_retry(
    session: Session,
    event_id: uuid.UUID,
    next_attempt_at: datetime,
) -> None:
    """Reschedule the existing outbox row and fence any dispatcher claim atomically."""
    outbox = session.execute(
        select(OutboxMessage)
        .where(OutboxMessage.event_id == event_id)
        .with_for_update()
    ).scalar_one_or_none()
    if outbox is None:
        outbox = OutboxMessage(event_id=event_id)
        session.add(outbox)
    outbox.status = "pending"
    outbox.published_at = None
    outbox.next_attempt_at = next_attempt_at
    outbox.claim_token = None
    outbox.claimed_by = None
    outbox.lease_expires_at = None


def claim_delivery(
    event_id: uuid.UUID,
    session_factory: Callable[[], Session] = SessionLocal,
    *,
    max_attempts: int | None = None,
    lease_seconds: int | None = None,
) -> DeliveryClaim | None:
    """Atomically claim an eligible event and allocate its next delivery attempt.

    ``delivery_attempt_count`` is the highest allocated number, so allocation uses
    ``delivery_attempt_count + 1`` while the event row is locked.
    """
    max_attempts = settings.DELIVERY_MAX_ATTEMPTS if max_attempts is None else max_attempts
    lease_seconds = settings.DELIVERY_LEASE_SECONDS if lease_seconds is None else lease_seconds
    if max_attempts < 1 or lease_seconds < 1:
        raise ValueError("max_attempts and lease_seconds must be positive")

    result: DeliveryClaim | None = None
    with session_factory() as session:
        with session.begin():
            event = session.execute(
                select(Event).where(Event.id == event_id).with_for_update()
            ).scalar_one_or_none()
            if event is None:
                return None

            now = _database_now(session)
            is_ready = event.status == "ready_for_delivery"
            retry_is_due = (
                event.status == "retry_scheduled"
                and event.next_attempt_at is not None
                and event.next_attempt_at <= now
            )
            if not (is_ready or retry_is_due):
                return None

            endpoint = session.execute(
                select(Endpoint)
                .where(Endpoint.id == event.endpoint_id)
                .with_for_update()
            ).scalar_one_or_none()
            if endpoint is None:
                return None
            # Soft deletion intentionally sets is_active=False, but accepted events
            # remain deliverable. Manual deactivation on a live endpoint pauses claims.
            if endpoint.deleted_at is None and not endpoint.is_active:
                return None

            if event.delivery_attempt_count >= max_attempts:
                event.status = "failed_permanently"
                event.next_attempt_at = None
                return None

            attempt_number = event.delivery_attempt_count + 1
            token = uuid.uuid4()
            generation = event.delivery_generation + 1
            lease_until = now + timedelta(seconds=lease_seconds)
            attempt = DeliveryAttempt(
                event_id=event.id,
                attempt_number=attempt_number,
                outcome="in_progress",
                attempted_at=now,
            )
            event.delivery_attempt_count = attempt_number
            event.delivery_generation = generation
            event.delivery_token = token
            event.delivery_lease_until = lease_until
            event.next_attempt_at = None
            event.delivered_at = None
            event.status = "delivering"
            session.add(attempt)
            session.flush()
            result = DeliveryClaim(
                event_id=event.id,
                attempt_id=attempt.id,
                attempt_number=attempt_number,
                delivery_token=token,
                delivery_generation=generation,
                lease_until=lease_until,
            )
    return result


def complete_delivery(
    claim: DeliveryClaim,
    result: DeliveryResult,
    session_factory: Callable[[], Session] = SessionLocal,
    *,
    max_attempts: int | None = None,
    retry_base_seconds: int | None = None,
    retry_max_seconds: int | None = None,
    uniform: Callable[[float, float], float] = random.uniform,
) -> bool:
    """Persist a normalized attempt outcome only while the claim still owns the event."""
    if result.outcome not in {"succeeded", "retryable_failure", "permanent_failure"}:
        raise ValueError("Unsupported delivery outcome")
    if result.duration_ms < 0:
        raise ValueError("duration_ms must be nonnegative")
    if result.response_status is not None and not 100 <= result.response_status <= 599:
        raise ValueError("response_status must be an HTTP status code")
    if result.error_class is not None and len(result.error_class) > 64:
        raise ValueError("error_class must be at most 64 characters")
    if result.error_class is not None and result.error_class not in SAFE_ERROR_SUMMARIES:
        raise ValueError("error_class must be a reviewed delivery classification")
    if result.retry_after_seconds is not None:
        if result.outcome != "retryable_failure":
            raise ValueError("retry_after_seconds is valid only for retryable failures")
        if not math.isfinite(result.retry_after_seconds) or result.retry_after_seconds < 0:
            raise ValueError("retry_after_seconds must be a finite nonnegative value")

    max_attempts = settings.DELIVERY_MAX_ATTEMPTS if max_attempts is None else max_attempts
    retry_base_seconds = (
        settings.DELIVERY_RETRY_BASE_SECONDS
        if retry_base_seconds is None
        else retry_base_seconds
    )
    retry_max_seconds = (
        settings.DELIVERY_RETRY_MAX_SECONDS if retry_max_seconds is None else retry_max_seconds
    )
    if max_attempts < 1 or retry_base_seconds < 1 or retry_max_seconds < 1:
        raise ValueError("delivery retry settings must be positive")

    with session_factory() as session:
        with session.begin():
            event = session.execute(
                select(Event).where(Event.id == claim.event_id).with_for_update()
            ).scalar_one_or_none()
            now = _database_now(session)
            if (
                event is None
                or event.status != "delivering"
                or event.delivery_token != claim.delivery_token
                or event.delivery_generation != claim.delivery_generation
                or event.delivery_lease_until is None
                or event.delivery_lease_until <= now
            ):
                return False

            attempt = session.execute(
                select(DeliveryAttempt)
                .where(
                    DeliveryAttempt.id == claim.attempt_id,
                    DeliveryAttempt.event_id == event.id,
                    DeliveryAttempt.attempt_number == event.delivery_attempt_count,
                    DeliveryAttempt.outcome == "in_progress",
                )
                .with_for_update()
            ).scalar_one_or_none()
            if attempt is None:
                return False

            attempt.outcome = result.outcome
            attempt.completed_at = now
            attempt.duration_ms = result.duration_ms
            attempt.response_status = result.response_status
            attempt.error_class = result.error_class
            attempt.error_summary = _safe_summary(result.error_class)

            event.delivery_token = None
            event.delivery_lease_until = None
            event.next_attempt_at = None
            if result.outcome == "succeeded":
                event.status = "delivered"
                event.delivered_at = now
            elif result.outcome == "permanent_failure" or event.delivery_attempt_count >= max_attempts:
                event.status = "failed_permanently"
                event.delivered_at = None
            else:
                delay = _retry_delay_seconds(
                    attempt.attempt_number,
                    base_seconds=retry_base_seconds,
                    max_seconds=retry_max_seconds,
                    uniform=uniform,
                    retry_after_seconds=result.retry_after_seconds,
                )
                next_attempt_at = now + timedelta(seconds=delay)
                event.status = "retry_scheduled"
                event.delivered_at = None
                event.next_attempt_at = next_attempt_at
                _reset_outbox_for_retry(session, event.id, next_attempt_at)
    return True


def recover_expired_deliveries(
    session_factory: Callable[[], Session] = SessionLocal,
    *,
    limit: int = 100,
    max_attempts: int | None = None,
    retry_base_seconds: int | None = None,
    retry_max_seconds: int | None = None,
    uniform: Callable[[float, float], float] = random.uniform,
) -> int:
    """Fence expired workers, mark their attempt unknown, and retry or fail the event."""
    if limit < 1:
        raise ValueError("limit must be positive")
    max_attempts = settings.DELIVERY_MAX_ATTEMPTS if max_attempts is None else max_attempts
    retry_base_seconds = (
        settings.DELIVERY_RETRY_BASE_SECONDS
        if retry_base_seconds is None
        else retry_base_seconds
    )
    retry_max_seconds = (
        settings.DELIVERY_RETRY_MAX_SECONDS if retry_max_seconds is None else retry_max_seconds
    )
    if max_attempts < 1 or retry_base_seconds < 1 or retry_max_seconds < 1:
        raise ValueError("delivery retry settings must be positive")

    recovered = 0
    with session_factory() as session:
        with session.begin():
            events = session.execute(
                select(Event)
                .where(
                    Event.status == "delivering",
                    Event.delivery_lease_until <= func.clock_timestamp(),
                )
                .order_by(Event.delivery_lease_until)
                .limit(limit)
                .with_for_update(skip_locked=True)
            ).scalars().all()

            for event in events:
                event_id = event.id
                try:
                    # Isolate each row so one inconsistent event does not roll back
                    # unrelated recoveries in this batch.
                    with session.begin_nested():
                        # The event row was locked by the SELECT above. Read a fresh
                        # PostgreSQL timestamp for this record so later batch rows do
                        # not inherit a stale completion or retry schedule time.
                        event_now = _database_now(session)
                        attempt = session.execute(
                            select(DeliveryAttempt)
                            .where(
                                DeliveryAttempt.event_id == event_id,
                                DeliveryAttempt.attempt_number == event.delivery_attempt_count,
                                DeliveryAttempt.outcome == "in_progress",
                            )
                            .with_for_update()
                        ).scalar_one_or_none()
                        if attempt is None:
                            raise DeliveryConsistencyError("missing_in_progress_attempt")

                        attempt.outcome = "interrupted"
                        attempt.completed_at = event_now
                        attempt.duration_ms = max(
                            0,
                            int((event_now - attempt.attempted_at).total_seconds() * 1000),
                        )
                        attempt.error_class = "worker_lost"
                        attempt.error_summary = _safe_summary("worker_lost")

                        event.delivery_token = None
                        event.delivery_lease_until = None
                        event.delivered_at = None
                        if event.delivery_attempt_count >= max_attempts:
                            event.status = "failed_permanently"
                            event.next_attempt_at = None
                        else:
                            delay = _retry_delay_seconds(
                                attempt.attempt_number,
                                base_seconds=retry_base_seconds,
                                max_seconds=retry_max_seconds,
                                uniform=uniform,
                            )
                            next_attempt_at = event_now + timedelta(seconds=delay)
                            event.status = "retry_scheduled"
                            event.next_attempt_at = next_attempt_at
                            _reset_outbox_for_retry(session, event_id, next_attempt_at)
                        session.flush()
                except DeliveryConsistencyError as exc:
                    logger.error(
                        "Skipping inconsistent expired delivery event %s (classification=%s)",
                        event_id,
                        exc.classification,
                    )
                    continue
                except IntegrityError:
                    logger.error(
                        "Skipping expired delivery event %s (classification=database_constraint)",
                        event_id,
                    )
                    continue
                recovered += 1
    return recovered
