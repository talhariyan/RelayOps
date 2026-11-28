"""Celery task entry points; outbound delivery is intentionally not implemented here."""

import uuid

from celery.app.task import Task
from sqlalchemy.exc import SQLAlchemyError

from app.core.config import settings
from app.worker.celery_app import celery_app
from app.worker.event_processor import claim_event, complete_event


@celery_app.task(
    bind=True,
    name="app.worker.tasks.process_event",
    acks_late=True,
    reject_on_worker_lost=True,
    autoretry_for=(SQLAlchemyError,),
    max_retries=settings.WORKER_TASK_MAX_RETRIES,
    retry_backoff=True,
    retry_backoff_max=settings.WORKER_TASK_RETRY_MAX_SECONDS,
    retry_jitter=True,
    ignore_result=True,
)
def process_event(self: Task, event_id: str) -> str:
    """Move one event to ready_for_delivery; make no outbound HTTP request."""
    parsed_id = uuid.UUID(event_id)
    claim_token = claim_event(parsed_id)
    if claim_token is None:
        return "ignored_duplicate_or_missing"
    if not complete_event(parsed_id, claim_token):
        return "claim_lost"
    return "ready_for_delivery"
