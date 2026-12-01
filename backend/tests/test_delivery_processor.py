"""PostgreSQL integration tests for worker-to-engine delivery orchestration."""

from datetime import datetime, timedelta, timezone
import uuid

import pytest
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.core.security import (
    SecretDecryptionError,
    encrypt_signing_secret,
    generate_signing_secret,
)
from app.database import engine
from app.models import DeliveryAttempt, Endpoint, Event, OutboxMessage, User
from app.services.delivery_service import (
    DeliveryResult,
    claim_delivery,
    recover_expired_deliveries,
)
from app.services.endpoint_service import rotate_endpoint_secret
from app.services.http_delivery.ssrf import SSRFValidationError
from app.worker import delivery_processor, outbox_dispatcher
from app.worker.delivery_processor import process_delivery
from app.worker.outbox_dispatcher import (
    OutboxClaim,
    finalize_publish,
)
from app.worker.tasks import process_event


def _create_event(
    *,
    status: str = "ready_for_delivery",
    endpoint_active: bool = True,
    deleted: bool = False,
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    user_id = uuid.uuid4()
    endpoint_id = uuid.uuid4()
    event_id = uuid.uuid4()
    ciphertext, nonce = encrypt_signing_secret(
        generate_signing_secret(), associated_data=str(endpoint_id).encode("utf-8")
    )
    with Session(engine) as session:
        user = User(
            id=user_id,
            email=f"delivery-processor-{uuid.uuid4()}@relayops.dev",
            password_hash="$2b$12$examplehashedpasswordvalue000000000000000000000000",
        )
        session.add(user)
        session.add(
            Endpoint(
                id=endpoint_id,
                user_id=user_id,
                url="https://hooks.example.com/delivery",
                is_active=endpoint_active,
                deleted_at=datetime.now(timezone.utc) if deleted else None,
                signing_secret_ciphertext=ciphertext,
                signing_secret_nonce=nonce,
            )
        )
        session.flush()
        session.add(
            Event(
                id=event_id,
                endpoint_id=endpoint_id,
                event_type="payment.completed",
                payload={"payment_id": "pay_123", "amount": 1500},
                status=status,
            )
        )
        session.add(OutboxMessage(event_id=event_id))
        session.commit()
    return user_id, endpoint_id, event_id


def _delete_user(user_id: uuid.UUID) -> None:
    with Session(engine) as session:
        user = session.get(User, user_id)
        if user is not None:
            session.delete(user)
            session.commit()


def _stored_state(event_id: uuid.UUID) -> tuple[Event, list[DeliveryAttempt], OutboxMessage]:
    with Session(engine) as session:
        event = session.get(Event, event_id)
        assert event is not None
        attempts = list(
            session.execute(
                select(DeliveryAttempt)
                .where(DeliveryAttempt.event_id == event_id)
                .order_by(DeliveryAttempt.attempt_number)
            ).scalars()
        )
        outbox = session.execute(
            select(OutboxMessage).where(OutboxMessage.event_id == event_id)
        ).scalar_one()
        session.expunge(event)
        for attempt in attempts:
            session.expunge(attempt)
        session.expunge(outbox)
        return event, attempts, outbox


def _fake_http(monkeypatch: pytest.MonkeyPatch, result: DeliveryResult):
    destinations: list[str] = []
    requests: list[dict] = []

    def resolve(url: str):
        destinations.append(url)
        return object()

    def deliver(destination, **kwargs):
        requests.append({"destination": destination, **kwargs})
        return result

    monkeypatch.setattr(delivery_processor, "resolve_and_validate_destination", resolve)
    monkeypatch.setattr(delivery_processor, "deliver_webhook", deliver)
    return destinations, requests


def test_pending_event_is_prepared_then_delivered(monkeypatch: pytest.MonkeyPatch) -> None:
    user_id, _, event_id = _create_event(status="pending")
    _, requests = _fake_http(monkeypatch, DeliveryResult("succeeded", 12, response_status=204))
    try:
        result = process_event.apply(args=[str(event_id)], throw=True)
        event, attempts, _ = _stored_state(event_id)
        assert result.state == "SUCCESS"
        assert result.result == "completed"
        assert event.status == "delivered"
        assert len(attempts) == 1 and attempts[0].outcome == "succeeded"
        assert len(requests) == 1
        assert requests[0]["event_id"] == event_id
        assert requests[0]["event_type"] == "payment.completed"
        assert requests[0]["payload"] == {"payment_id": "pay_123", "amount": 1500}
        assert requests[0]["signing_secret"]
    finally:
        _delete_user(user_id)


@pytest.mark.parametrize(
    ("outcome", "status", "attempt_outcome", "response_status", "error_class"),
    [
        ("retryable_failure", "retry_scheduled", "retryable_failure", 503, "http_5xx"),
        ("permanent_failure", "failed_permanently", "permanent_failure", 400, "http_4xx"),
    ],
)
def test_ready_event_passes_normalized_http_result_to_lifecycle(
    monkeypatch: pytest.MonkeyPatch,
    outcome: str,
    status: str,
    attempt_outcome: str,
    response_status: int,
    error_class: str,
) -> None:
    user_id, _, event_id = _create_event()
    _, requests = _fake_http(
        monkeypatch,
        DeliveryResult(
            outcome, 19, response_status=response_status, error_class=error_class
        ),
    )
    try:
        assert process_delivery(event_id) == "completed"
        event, attempts, outbox = _stored_state(event_id)
        assert event.status == status
        assert attempts[0].outcome == attempt_outcome
        assert len(requests) == 1
        if status == "retry_scheduled":
            assert event.next_attempt_at is not None
            assert outbox.status == "pending"
            assert outbox.next_attempt_at == event.next_attempt_at
    finally:
        _delete_user(user_id)


def test_duplicate_task_and_active_lease_do_not_make_another_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user_id, _, event_id = _create_event()
    _, requests = _fake_http(monkeypatch, DeliveryResult("succeeded", 1, response_status=200))
    try:
        assert process_delivery(event_id) == "completed"
        assert process_delivery(event_id) == "ignored_not_eligible"
        event, attempts, _ = _stored_state(event_id)
        assert event.status == "delivered"
        assert len(attempts) == 1
        assert len(requests) == 1
    finally:
        _delete_user(user_id)

    user_id, _, event_id = _create_event()
    try:
        claim = delivery_processor.claim_delivery(event_id)
        assert claim is not None
        assert process_delivery(event_id) == "ignored_not_eligible"
        event, attempts, _ = _stored_state(event_id)
        assert event.status == "delivering"
        assert len(attempts) == 1 and attempts[0].outcome == "in_progress"
        assert len(requests) == 1
    finally:
        _delete_user(user_id)


def test_ssrf_failure_is_classified_without_calling_http(monkeypatch: pytest.MonkeyPatch) -> None:
    user_id, _, event_id = _create_event()
    calls: list[bool] = []

    def reject(_url: str):
        raise SSRFValidationError(
            "Destination configuration is invalid",
            error_class="configuration_error",
            retryable=False,
        )

    monkeypatch.setattr(delivery_processor, "resolve_and_validate_destination", reject)
    monkeypatch.setattr(delivery_processor, "deliver_webhook", lambda *_a, **_k: calls.append(True))
    try:
        assert process_delivery(event_id) == "completed"
        event, attempts, _ = _stored_state(event_id)
        assert event.status == "failed_permanently"
        assert attempts[0].error_class == "configuration_error"
        assert attempts[0].error_summary == "Endpoint configuration is invalid"
        assert calls == []
    finally:
        _delete_user(user_id)


def test_secret_decryption_failure_is_safe_permanent_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user_id, _, event_id = _create_event()
    calls: list[bool] = []
    monkeypatch.setattr(
        delivery_processor,
        "get_decrypted_signing_secret",
        lambda _endpoint: (_ for _ in ()).throw(SecretDecryptionError("sensitive ciphertext detail")),
    )
    monkeypatch.setattr(delivery_processor, "deliver_webhook", lambda *_a, **_k: calls.append(True))
    try:
        assert process_delivery(event_id) == "completed"
        event, attempts, _ = _stored_state(event_id)
        assert event.status == "failed_permanently"
        assert attempts[0].error_summary == "Endpoint configuration is invalid"
        assert "sensitive" not in attempts[0].error_summary
        assert calls == []
    finally:
        _delete_user(user_id)


def test_manual_deactivation_pauses_claim_but_soft_deletion_does_not(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user_id, _, inactive_id = _create_event(endpoint_active=False)
    calls: list[bool] = []
    monkeypatch.setattr(delivery_processor, "deliver_webhook", lambda *_a, **_k: calls.append(True))
    try:
        assert process_delivery(inactive_id) == "ignored_not_eligible"
        event, attempts, _ = _stored_state(inactive_id)
        assert event.delivery_attempt_count == 0
        assert attempts == []
    finally:
        _delete_user(user_id)

    user_id, _, deleted_id = _create_event(endpoint_active=False, deleted=True)
    _fake_http(monkeypatch, DeliveryResult("succeeded", 2, response_status=202))
    try:
        assert process_delivery(deleted_id) == "completed"
        event, attempts, _ = _stored_state(deleted_id)
        assert event.status == "delivered"
        assert len(attempts) == 1
    finally:
        _delete_user(user_id)


def test_current_url_and_rotated_secret_are_used_for_accepted_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user_id, endpoint_id, event_id = _create_event()
    with Session(engine) as session:
        session.get(Endpoint, endpoint_id).url = "https://new.example.com/current"
        session.commit()
    with Session(engine) as session:
        user = session.get(User, user_id)
        _, current_secret = rotate_endpoint_secret(session, user, endpoint_id)

    destinations, requests = _fake_http(
        monkeypatch, DeliveryResult("succeeded", 4, response_status=200)
    )
    try:
        assert process_delivery(event_id) == "completed"
        assert destinations == ["https://new.example.com/current"]
        assert requests[0]["signing_secret"] == current_secret
    finally:
        _delete_user(user_id)


def test_retry_due_time_is_enforced_before_resolving_or_sending(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user_id, _, event_id = _create_event(status="retry_scheduled")
    calls: list[bool] = []
    monkeypatch.setattr(
        delivery_processor,
        "resolve_and_validate_destination",
        lambda _url: calls.append(True),
    )
    try:
        future = datetime.now(timezone.utc) + timedelta(minutes=2)
        with Session(engine) as session:
            event = session.get(Event, event_id)
            outbox = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_id)
            ).scalar_one()
            event.next_attempt_at = future
            outbox.status = "pending"
            outbox.next_attempt_at = future
            session.commit()
        assert process_delivery(event_id) == "ignored_not_eligible"
        event, attempts, _ = _stored_state(event_id)
        assert event.delivery_attempt_count == 0
        assert attempts == []
        assert calls == []
    finally:
        _delete_user(user_id)


def test_engine_exception_leaves_attempt_for_lease_recovery(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    user_id, _, event_id = _create_event()
    monkeypatch.setattr(
        delivery_processor,
        "resolve_and_validate_destination",
        lambda _url: object(),
    )
    monkeypatch.setattr(
        delivery_processor,
        "deliver_webhook",
        lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("body=private payload")),
    )
    try:
        result = process_event.apply(args=[str(event_id)], throw=True)
        event, attempts, _ = _stored_state(event_id)
        assert result.result == "deferred_to_recovery"
        assert event.status == "delivering"
        assert attempts[0].outcome == "in_progress"
        assert "private payload" not in caplog.text

        with Session(engine) as session:
            row = session.get(Event, event_id)
            row.delivery_lease_until = datetime.now(timezone.utc) - timedelta(seconds=1)
            session.commit()
        assert recover_expired_deliveries(
            max_attempts=4,
            retry_base_seconds=10,
            retry_max_seconds=60,
            uniform=lambda _low, high: high,
        ) == 1
        event, attempts, outbox = _stored_state(event_id)
        assert event.status == "retry_scheduled"
        assert attempts[0].outcome == "interrupted"
        assert attempts[0].error_class == "worker_lost"
        assert outbox.status == "pending"
    finally:
        _delete_user(user_id)


def test_completion_database_failure_after_remote_success_recovers_as_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user_id, _, event_id = _create_event()
    _fake_http(monkeypatch, DeliveryResult("succeeded", 8, response_status=204))
    monkeypatch.setattr(
        delivery_processor,
        "complete_delivery",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            OperationalError("database failed", {}, RuntimeError("sensitive db detail"))
        ),
    )
    try:
        result = process_event.apply(args=[str(event_id)], throw=True)
        event, attempts, _ = _stored_state(event_id)
        assert result.result == "deferred_to_recovery"
        assert event.status == "delivering"
        assert attempts[0].outcome == "in_progress"

        with Session(engine) as session:
            row = session.get(Event, event_id)
            row.delivery_lease_until = datetime.now(timezone.utc) - timedelta(seconds=1)
            session.commit()
        assert recover_expired_deliveries(
            max_attempts=4,
            retry_base_seconds=10,
            retry_max_seconds=60,
            uniform=lambda _low, high: high,
        ) == 1
        event, attempts, _ = _stored_state(event_id)
        assert event.status == "retry_scheduled"
        assert attempts[0].outcome == "interrupted"
    finally:
        _delete_user(user_id)


def test_dispatcher_recovers_expired_delivery_and_fences_old_dispatcher(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user_id, _, event_id = _create_event()
    unrelated_user_id, _, unrelated_event_id = _create_event(status="ready_for_delivery")
    claim = claim_delivery(event_id)
    assert claim is not None
    with Session(engine) as session:
        event = session.get(Event, event_id)
        outbox = session.execute(
            select(OutboxMessage).where(OutboxMessage.event_id == event_id)
        ).scalar_one()
        event.delivery_lease_until = datetime.now(timezone.utc) - timedelta(seconds=1)
        outbox.status = "processing"
        outbox.claim_token = uuid.uuid4()
        outbox.claimed_by = "expired-dispatcher"
        outbox.lease_expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        outbox_id = outbox.id
        old_dispatcher_claim = OutboxClaim(
            id=outbox.id,
            event_id=event_id,
            claim_token=outbox.claim_token,
            publish_attempts=outbox.publish_attempts,
        )
        session.commit()
    stale_published_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    with Session(engine) as session:
        unrelated_outbox = session.execute(
            select(OutboxMessage).where(OutboxMessage.event_id == unrelated_event_id)
        ).scalar_one()
        unrelated_outbox.status = "published"
        unrelated_outbox.published_at = stale_published_at
        session.commit()

    # Keep this assertion local to this event; claim_batch has separate tests for
    # global multi-worker selection and SKIP LOCKED behavior.
    monkeypatch.setattr(outbox_dispatcher, "claim_batch", lambda _factory: [])
    rediscovery_calls: list[bool] = []

    def isolate_unconsumed_recovery(_session_factory) -> int:
        # This test exercises delivery-lease recovery only. Keep the unrelated
        # stale ready row below outside this dispatcher's rediscovery operation.
        rediscovery_calls.append(True)
        return 0

    monkeypatch.setattr(
        outbox_dispatcher,
        "recover_unconsumed_messages",
        isolate_unconsumed_recovery,
    )
    published: list[uuid.UUID] = []
    try:
        assert outbox_dispatcher.dispatch_once(publish=published.append) == 0
        assert rediscovery_calls == [True]
        event, attempts, outbox = _stored_state(event_id)
        assert published == []
        assert event.status == "retry_scheduled"
        assert attempts[0].outcome == "interrupted"
        assert outbox.status == "pending"
        assert outbox.claim_token is None
        assert outbox.claimed_by is None
        assert not finalize_publish(old_dispatcher_claim, succeeded=True)
        with Session(engine) as session:
            stored_outbox = session.get(OutboxMessage, outbox_id)
            assert stored_outbox.status == "pending"
            assert stored_outbox.published_at is None
            untouched = session.execute(
                select(OutboxMessage).where(
                    OutboxMessage.event_id == unrelated_event_id
                )
            ).scalar_one()
            assert untouched.status == "published"
            assert untouched.published_at == stale_published_at
    finally:
        _delete_user(user_id)
        _delete_user(unrelated_user_id)
