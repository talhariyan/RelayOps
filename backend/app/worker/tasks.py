"""Celery task entry points for durable event preparation and delivery."""

import logging
import uuid

from celery.app.task import Task

from app.worker.celery_app import celery_app
from app.worker.delivery_processor import process_delivery
from app.worker.event_processor import claim_event, complete_event

logger = logging.getLogger(__name__)


@celery_app.task(
    bind=True,
    name="app.worker.tasks.process_event",
    acks_late=True,
    reject_on_worker_lost=True,
    ignore_result=True,
)
def process_event(self: Task, event_id: str) -> str:
    """Prepare an accepted event, then attempt delivery under a DB lease."""
    try:
        parsed_id = uuid.UUID(event_id)
    except (TypeError, ValueError):
        return "ignored_invalid_event_id"

    try:
        claim_token = claim_event(parsed_id)
        if claim_token is not None:
            complete_event(parsed_id, claim_token)
        # A missing Stage 4 claim is not itself a reason to stop: the event may
        # already be ready or due for delivery. claim_delivery is authoritative.
        return process_delivery(parsed_id)
    except Exception as exc:
        # Do not log arbitrary exception text: database/transport exceptions can
        # contain connection details or user-controlled destination information.
        logger.error(
            "Event task deferred for %s (error_type=%s)",
            parsed_id,
            type(exc).__name__,
        )
        # The event-processing or delivery lease / outbox reconciler owns recovery.
        return "deferred_to_recovery"
