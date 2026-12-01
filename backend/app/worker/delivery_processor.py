"""Orchestrate one claimed webhook delivery outside database transactions."""

from __future__ import annotations

from collections.abc import Callable
import time
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import SecretDecryptionError
from app.database import SessionLocal
from app.models import Endpoint, Event
from app.services.delivery_service import (
    DeliveryResult,
    claim_delivery,
    complete_delivery,
)
from app.services.endpoint_service import get_decrypted_signing_secret
from app.services.http_delivery.engine import deliver_webhook
from app.services.http_delivery.ssrf import (
    SSRFValidationError,
    resolve_and_validate_destination,
)


def _elapsed_ms(started_at: float) -> int:
    return max(0, int((time.monotonic() - started_at) * 1000))


def _preflight_failure(error: SSRFValidationError, started_at: float) -> DeliveryResult:
    """Convert the validator's reviewed classification into the lifecycle contract."""
    return DeliveryResult(
        outcome="retryable_failure" if error.retryable else "permanent_failure",
        duration_ms=_elapsed_ms(started_at),
        error_class=error.error_class,
    )


def _configuration_failure(started_at: float) -> DeliveryResult:
    """Return a fixed, non-sensitive result for known local configuration failures."""
    return DeliveryResult(
        outcome="permanent_failure",
        duration_ms=_elapsed_ms(started_at),
        error_class="configuration_error",
    )


def process_delivery(
    event_id: uuid.UUID,
    session_factory: Callable[[], Session] = SessionLocal,
) -> str:
    """Claim and execute at most one HTTP request for this task invocation.

    The claim commits before any configuration is loaded. The read session is
    closed before DNS resolution and HTTP. Unexpected errors are deliberately
    allowed to escape so the task boundary can log only a safe classification;
    the durable lease recovery path handles the uncertain attempt.
    """
    claim = claim_delivery(event_id, session_factory)
    if claim is None:
        return "ignored_not_eligible"

    preflight_started = time.monotonic()
    result: DeliveryResult | None = None
    with session_factory() as session:
        row = session.execute(
            select(Event, Endpoint)
            .join(Endpoint, Endpoint.id == Event.endpoint_id)
            .where(Event.id == event_id)
        ).one_or_none()
        if row is None:
            result = _configuration_failure(preflight_started)
        else:
            event, endpoint = row
            # Copy the request fields while the read session is alive. The endpoint
            # is intentionally not filtered by deleted_at: accepted events survive
            # soft deletion. claim_delivery already enforced manual deactivation.
            event_type = event.event_type
            payload = event.payload
            endpoint_url = endpoint.url
            try:
                signing_secret = get_decrypted_signing_secret(endpoint)
            except SecretDecryptionError:
                result = _configuration_failure(preflight_started)

    if result is not None:
        return "completed" if complete_delivery(claim, result, session_factory) else "claim_lost"

    try:
        destination = resolve_and_validate_destination(endpoint_url)
    except SSRFValidationError as error:
        result = _preflight_failure(error, preflight_started)
        return "completed" if complete_delivery(claim, result, session_factory) else "claim_lost"

    # No SQLAlchemy session or transaction is open during network activity.
    result = deliver_webhook(
        destination,
        signing_secret=signing_secret,
        event_id=event_id,
        event_type=event_type,
        payload=payload,
    )
    return "completed" if complete_delivery(claim, result, session_factory) else "claim_lost"
