"""PostgreSQL integration tests for the delivery lifecycle service."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import fields
from datetime import datetime, timedelta, timezone
import base64
import math
from threading import Barrier
import time
from typing import get_type_hints
import uuid

import pytest
from sqlalchemy import event as sqlalchemy_event, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.security import encrypt_signing_secret, generate_signing_secret
from app.database import SessionLocal, engine
from app.core.config import Settings
from app.models import DeliveryAttempt, Endpoint, Event, OutboxMessage, User
from app.services.delivery_service import (
    DeliveryClaim,
    DeliveryResult,
    claim_delivery,
    complete_delivery,
    recover_expired_deliveries,
    _retry_delay_seconds,
)
from app.services.http_delivery.engine import DeliveryResult as HTTPDeliveryResult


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
        session.add(
            User(
                id=user_id,
                email=f"delivery-{uuid.uuid4()}@relayops.dev",
                password_hash="$2b$12$examplehashedpasswordvalue000000000000000000000000",
            )
        )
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
                event_type="delivery.test",
                payload={"example": True},
                status=status,
                next_attempt_at=(
                    func.now() if status == "retry_scheduled" else None
                ),
            )
        )
        session.flush()
        session.add(OutboxMessage(event_id=event_id))
        session.commit()
    return user_id, endpoint_id, event_id


def _delete_user(user_id: uuid.UUID) -> None:
    with Session(engine) as session:
        user = session.get(User, user_id)
        if user is not None:
            session.delete(user)
            session.commit()


def _event_and_attempt(event_id: uuid.UUID) -> tuple[Event, list[DeliveryAttempt]]:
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
        session.expunge(event)
        for attempt in attempts:
            session.expunge(attempt)
        return event, attempts


def test_http_engine_result_matches_and_is_consumed_by_lifecycle_contract() -> None:
    lifecycle_fields = fields(DeliveryResult)
    http_fields = fields(HTTPDeliveryResult)
    assert [field.name for field in http_fields] == [field.name for field in lifecycle_fields]
    assert [field.default for field in http_fields] == [field.default for field in lifecycle_fields]
    lifecycle_types = get_type_hints(DeliveryResult)
    http_types = get_type_hints(HTTPDeliveryResult)
    assert http_types == lifecycle_types

    user_id, _, event_id = _create_event()
    try:
        claim = claim_delivery(event_id, max_attempts=3)
        assert claim is not None
        result = HTTPDeliveryResult(
            outcome="retryable_failure",
            duration_ms=27,
            response_status=503,
            error_class="http_5xx",
            retry_after_seconds=12.0,
        )
        assert complete_delivery(
            claim,
            result,
            max_attempts=3,
            retry_base_seconds=10,
            retry_max_seconds=100,
            uniform=lambda _low, _high: 4,
        )

        event, attempts = _event_and_attempt(event_id)
        assert event.status == "retry_scheduled"
        assert len(attempts) == 1
        assert attempts[0].outcome == "retryable_failure"
        assert attempts[0].response_status == 503
        assert attempts[0].error_class == "http_5xx"
        assert attempts[0].error_summary == "Destination returned a server error"
        assert event.next_attempt_at == attempts[0].completed_at + timedelta(seconds=12)
    finally:
        _delete_user(user_id)


def test_claim_allocates_attempt_and_duplicate_task_is_noop() -> None:
    user_id, _, event_id = _create_event()
    try:
        claim = claim_delivery(event_id, max_attempts=3, lease_seconds=30)
        assert claim is not None
        assert claim.attempt_number == 1
        assert claim.delivery_generation == 1
        assert claim.lease_until.tzinfo is not None
        assert claim_delivery(event_id, max_attempts=3) is None

        event, attempts = _event_and_attempt(event_id)
        assert event.status == "delivering"
        assert event.delivery_attempt_count == 1
        assert event.delivery_token == claim.delivery_token
        assert event.delivery_lease_until == claim.lease_until
        assert len(attempts) == 1
        assert attempts[0].outcome == "in_progress"
        assert attempts[0].attempt_number == 1
        assert attempts[0].completed_at is None
    finally:
        _delete_user(user_id)


def test_concurrent_claims_allocate_only_one_valid_attempt() -> None:
    user_id, _, event_id = _create_event()
    barrier = Barrier(2)

    def claim_once() -> DeliveryClaim | None:
        barrier.wait(timeout=5)
        return claim_delivery(event_id, max_attempts=4)

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            claims = list(pool.map(lambda _index: claim_once(), range(2)))
        successful = [claim for claim in claims if claim is not None]
        assert len(successful) == 1
        event, attempts = _event_and_attempt(event_id)
        assert event.delivery_attempt_count == 1
        assert event.status == "delivering"
        assert [attempt.attempt_number for attempt in attempts] == [1]
    finally:
        _delete_user(user_id)


def test_retry_completion_resets_and_invalidates_outbox_claim() -> None:
    user_id, _, event_id = _create_event()
    try:
        claim = claim_delivery(event_id, max_attempts=3)
        assert claim is not None
        old_dispatch_token = uuid.uuid4()
        with Session(engine) as session:
            outbox = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_id)
            ).scalar_one()
            outbox.status = "processing"
            outbox.claim_token = old_dispatch_token
            outbox.claimed_by = "dispatcher-old"
            outbox.lease_expires_at = datetime.now(timezone.utc)
            outbox.published_at = datetime.now(timezone.utc)
            session.commit()

        assert complete_delivery(
            claim,
            DeliveryResult(
                outcome="retryable_failure",
                duration_ms=42,
                response_status=503,
                error_class="http_5xx",
            ),
            max_attempts=3,
            retry_base_seconds=10,
            retry_max_seconds=100,
            uniform=lambda low, high: high,
        )
        with Session(engine) as session:
            event = session.get(Event, event_id)
            outbox = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_id)
            ).scalar_one()
            attempt = session.execute(
                select(DeliveryAttempt).where(DeliveryAttempt.id == claim.attempt_id)
            ).scalar_one()
            assert event.status == "retry_scheduled"
            assert event.next_attempt_at is not None
            assert event.delivery_token is None
            assert event.delivery_lease_until is None
            assert outbox.status == "pending"
            assert outbox.next_attempt_at == event.next_attempt_at
            assert outbox.published_at is None
            assert outbox.claim_token is None
            assert outbox.claimed_by is None
            assert outbox.lease_expires_at is None
            assert outbox.publish_attempts == 0
            assert attempt.outcome == "retryable_failure"
            assert attempt.response_status == 503
            assert attempt.duration_ms == 42
            assert attempt.completed_at is not None
            assert attempt.error_summary == "Destination returned a server error"
            assert complete_delivery(
                claim,
                DeliveryResult(outcome="succeeded", duration_ms=1, response_status=204),
                max_attempts=3,
            ) is False

        # The pre-reset dispatcher token is fenced by the nulled outbox claim token.
        from app.worker.outbox_dispatcher import OutboxClaim, finalize_publish

        stale = OutboxClaim(outbox.id, event_id, old_dispatch_token, 1)
        assert finalize_publish(stale, succeeded=True) is False
    finally:
        _delete_user(user_id)


def test_retry_claim_requires_due_time_and_numbers_follow_counter() -> None:
    user_id, _, event_id = _create_event()
    try:
        first = claim_delivery(event_id, max_attempts=4)
        assert first is not None
        assert complete_delivery(
            first,
            DeliveryResult(outcome="retryable_failure", duration_ms=2),
            max_attempts=4,
            retry_base_seconds=30,
            retry_max_seconds=30,
            uniform=lambda _low, high: high,
        )
        assert claim_delivery(event_id, max_attempts=4) is None

        with Session(engine) as session:
            event = session.get(Event, event_id)
            event.next_attempt_at = session.execute(select(func.now())).scalar_one()
            session.commit()
        second = claim_delivery(event_id, max_attempts=4)
        assert second is not None
        assert second.attempt_number == 2
        assert second.delivery_generation == 2
        assert second.delivery_token != first.delivery_token
        event, attempts = _event_and_attempt(event_id)
        assert event.delivery_attempt_count == 2
        assert [attempt.attempt_number for attempt in attempts] == [1, 2]
    finally:
        _delete_user(user_id)


def test_success_and_permanent_failure_are_terminal() -> None:
    user_id, _, event_id = _create_event()
    try:
        claim = claim_delivery(event_id)
        assert claim is not None
        assert complete_delivery(
            claim,
            DeliveryResult(outcome="succeeded", duration_ms=10, response_status=200),
        )
        event, attempts = _event_and_attempt(event_id)
        assert event.status == "delivered"
        assert event.delivered_at is not None
        assert event.delivery_token is None
        assert attempts[0].outcome == "succeeded"
        assert attempts[0].completed_at is not None
        assert claim_delivery(event_id) is None
        assert complete_delivery(
            claim,
            DeliveryResult(outcome="succeeded", duration_ms=10, response_status=200),
        ) is False
    finally:
        _delete_user(user_id)

    user_id, _, event_id = _create_event()
    try:
        claim = claim_delivery(event_id)
        assert claim is not None
        assert complete_delivery(
            claim,
            DeliveryResult(
                outcome="permanent_failure", duration_ms=4, response_status=400,
                error_class="http_4xx",
            ),
        )
        event, attempts = _event_and_attempt(event_id)
        assert event.status == "failed_permanently"
        assert event.next_attempt_at is None
        assert attempts[0].outcome == "permanent_failure"
    finally:
        _delete_user(user_id)


def test_max_attempts_exhaustion_on_completion_and_claim() -> None:
    user_id, _, event_id = _create_event()
    try:
        claim = claim_delivery(event_id, max_attempts=1)
        assert claim is not None
        assert complete_delivery(
            claim,
            DeliveryResult(outcome="retryable_failure", duration_ms=3),
            max_attempts=1,
        )
        event, _ = _event_and_attempt(event_id)
        assert event.status == "failed_permanently"
        assert event.next_attempt_at is None
        assert claim_delivery(event_id, max_attempts=1) is None
    finally:
        _delete_user(user_id)


def test_expired_lease_interrupts_attempt_and_fences_old_worker() -> None:
    user_id, _, event_id = _create_event()
    try:
        old_claim = claim_delivery(event_id, max_attempts=3, lease_seconds=5)
        assert old_claim is not None
        with Session(engine) as session:
            event = session.get(Event, event_id)
            event.delivery_lease_until = session.execute(
                select(func.clock_timestamp() - text("INTERVAL '10 seconds'"))
            ).scalar_one()
            session.commit()

        assert complete_delivery(
            old_claim,
            DeliveryResult(outcome="succeeded", duration_ms=1, response_status=200),
        ) is False
        assert recover_expired_deliveries(
            max_attempts=3,
            retry_base_seconds=1,
            retry_max_seconds=1,
            uniform=lambda _low, _high: 0,
        ) == 1
        event, attempts = _event_and_attempt(event_id)
        assert event.status == "retry_scheduled"
        assert event.delivery_token is None
        assert event.delivery_lease_until is None
        assert attempts[0].outcome == "interrupted"
        assert attempts[0].completed_at is not None
        assert attempts[0].error_class == "worker_lost"
        assert "unknown" in attempts[0].error_summary
        with Session(engine) as session:
            outbox = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_id)
            ).scalar_one()
            assert outbox.status == "pending"
            assert outbox.next_attempt_at == event.next_attempt_at
            assert outbox.published_at is None
            assert outbox.claim_token is None
            assert outbox.claimed_by is None
            assert outbox.lease_expires_at is None
        assert complete_delivery(
            old_claim,
            DeliveryResult(outcome="succeeded", duration_ms=1, response_status=200),
        ) is False

        new_claim = claim_delivery(event_id, max_attempts=3)
        assert new_claim is not None
        assert new_claim.attempt_number == 2
        assert new_claim.delivery_generation == old_claim.delivery_generation + 1
    finally:
        _delete_user(user_id)


def test_expired_lease_at_max_attempts_fails_permanently() -> None:
    user_id, _, event_id = _create_event()
    try:
        claim = claim_delivery(event_id, max_attempts=1)
        assert claim is not None
        with Session(engine) as session:
            event = session.get(Event, event_id)
            event.delivery_lease_until = session.execute(
                select(func.clock_timestamp() - text("INTERVAL '10 seconds'"))
            ).scalar_one()
            session.commit()
        assert recover_expired_deliveries(max_attempts=1) == 1
        event, attempts = _event_and_attempt(event_id)
        assert event.status == "failed_permanently"
        assert event.next_attempt_at is None
        assert attempts[0].outcome == "interrupted"
        assert attempts[0].completed_at is not None
    finally:
        _delete_user(user_id)


def test_inactive_endpoint_pauses_until_reactivation_but_soft_delete_remains_eligible() -> None:
    user_id, endpoint_id, inactive_event_id = _create_event(endpoint_active=False)
    try:
        assert claim_delivery(inactive_event_id) is None
        event, attempts = _event_and_attempt(inactive_event_id)
        assert event.status == "ready_for_delivery"
        assert event.delivery_attempt_count == 0
        assert attempts == []
        with Session(engine) as session:
            endpoint = session.get(Endpoint, endpoint_id)
            endpoint.is_active = True
            session.commit()
        resumed = claim_delivery(inactive_event_id)
        assert resumed is not None
        assert resumed.attempt_number == 1
    finally:
        _delete_user(user_id)

    user_id, _, deleted_event_id = _create_event(endpoint_active=False, deleted=True)
    try:
        claim = claim_delivery(deleted_event_id)
        assert claim is not None
        event, attempts = _event_and_attempt(deleted_event_id)
        assert event.status == "delivering"
        assert event.delivery_attempt_count == 1
        assert attempts[0].outcome == "in_progress"
    finally:
        _delete_user(user_id)


def test_claim_transaction_rolls_back_event_and_attempt_together() -> None:
    user_id, _, event_id = _create_event()

    def fail_attempt_insert(_mapper, _connection, _target) -> None:
        raise IntegrityError("forced attempt insert failure", {}, RuntimeError("forced"))

    sqlalchemy_event.listen(DeliveryAttempt, "before_insert", fail_attempt_insert)
    try:
        with pytest.raises(IntegrityError):
            claim_delivery(event_id)
        event, attempts = _event_and_attempt(event_id)
        assert event.status == "ready_for_delivery"
        assert event.delivery_attempt_count == 0
        assert event.delivery_generation == 0
        assert event.delivery_token is None
        assert attempts == []
    finally:
        sqlalchemy_event.remove(DeliveryAttempt, "before_insert", fail_attempt_insert)
        _delete_user(user_id)


@pytest.mark.parametrize(
    ("attempt_number", "base", "maximum", "jitter", "retry_after", "expected"),
    [
        (1, 10, 100, 4, None, 4),
        (1, 10, 100, 4, 0, 4),
        (1, 10, 100, 4, 8, 8),
        (1, 10, 100, 4, 100, 100),
        (3, 10, 100, 40, 50, 50),
        (1, 10, 30, 4, 500, 30),
    ],
)
def test_retry_after_combines_with_full_jitter_and_clamps(
    attempt_number: int,
    base: int,
    maximum: int,
    jitter: float,
    retry_after: float | None,
    expected: float,
) -> None:
    assert _retry_delay_seconds(
        attempt_number,
        base_seconds=base,
        max_seconds=maximum,
        uniform=lambda _low, _high: jitter,
        retry_after_seconds=retry_after,
    ) == expected


def test_retry_after_rejects_invalid_or_non_retryable_values() -> None:
    claim = DeliveryClaim(
        event_id=uuid.uuid4(),
        attempt_id=uuid.uuid4(),
        attempt_number=1,
        delivery_token=uuid.uuid4(),
        delivery_generation=1,
        lease_until=datetime.now(timezone.utc),
    )
    for retry_after in (-1, math.nan, math.inf):
        with pytest.raises(ValueError, match="retry_after_seconds"):
            complete_delivery(
                claim,
                DeliveryResult(
                    outcome="retryable_failure",
                    duration_ms=1,
                    retry_after_seconds=retry_after,
                ),
            )
    with pytest.raises(ValueError, match="only for retryable failures"):
        complete_delivery(
            claim,
            DeliveryResult(outcome="succeeded", duration_ms=1, retry_after_seconds=2),
        )


def test_safe_error_classification_never_persists_untrusted_summary() -> None:
    user_id, _, event_id = _create_event()
    try:
        claim = claim_delivery(event_id)
        assert claim is not None
        sensitive = "credential=secret-value"
        with pytest.raises(ValueError, match="reviewed delivery classification"):
            complete_delivery(
                claim,
                DeliveryResult(
                    outcome="retryable_failure",
                    duration_ms=1,
                    error_class=sensitive,
                ),
            )
        assert complete_delivery(
            claim,
            DeliveryResult(
                outcome="retryable_failure",
                duration_ms=1,
                error_class="connection_error",
            ),
            uniform=lambda _low, _high: 0,
        )
        event, attempts = _event_and_attempt(event_id)
        assert event.status == "retry_scheduled"
        assert attempts[0].error_summary == "Destination connection failed"
        assert "credential" not in attempts[0].error_summary
        assert "secret-value" not in attempts[0].error_summary
    finally:
        _delete_user(user_id)


def test_delivery_timing_configuration_is_validated(monkeypatch: pytest.MonkeyPatch) -> None:
    base = {
        "DATABASE_URL": "postgresql+psycopg://user:pass@localhost/db",
        "JWT_SECRET_KEY": "j" * 32,
        "SIGNING_SECRET_ENCRYPTION_KEY": base64.urlsafe_b64encode(b"k" * 32).decode(),
    }
    settings = Settings(**base)
    assert settings.DELIVERY_HTTP_DEADLINE_SECONDS < settings.CELERY_TASK_SOFT_TIME_LIMIT_SECONDS
    assert settings.CELERY_TASK_SOFT_TIME_LIMIT_SECONDS < settings.CELERY_TASK_HARD_TIME_LIMIT_SECONDS
    assert settings.DELIVERY_LEASE_SECONDS > (
        settings.CELERY_TASK_HARD_TIME_LIMIT_SECONDS + settings.DELIVERY_RECOVERY_MARGIN_SECONDS
    )
    with pytest.raises(ValueError, match="must exceed the Celery hard limit"):
        Settings(**base, DELIVERY_LEASE_SECONDS=120)
    with pytest.raises(ValueError, match="below the Celery soft time limit"):
        Settings(**base, DELIVERY_HTTP_DEADLINE_SECONDS=60)
    with pytest.raises(ValueError, match="at least two recovery poll intervals"):
        Settings(**base, DELIVERY_RECOVERY_MARGIN_SECONDS=9)

    # Environment overrides go through the same Pydantic model validator used
    # when the process-level settings singleton is constructed at startup.
    monkeypatch.setenv("DATABASE_URL", base["DATABASE_URL"])
    monkeypatch.setenv("JWT_SECRET_KEY", base["JWT_SECRET_KEY"])
    monkeypatch.setenv("SIGNING_SECRET_ENCRYPTION_KEY", base["SIGNING_SECRET_ENCRYPTION_KEY"])
    monkeypatch.setenv("DELIVERY_HTTP_DEADLINE_SECONDS", "80")
    with pytest.raises(ValueError, match="below the Celery soft time limit"):
        Settings(_env_file=None)


def test_recovery_isolates_inconsistent_expired_event(caplog) -> None:
    bad_user, _, bad_event_id = _create_event()
    good_user, _, good_event_id = _create_event()
    try:
        good_claim = claim_delivery(good_event_id, max_attempts=3)
        assert good_claim is not None
        with Session(engine) as session:
            expired_at = session.execute(
                select(func.clock_timestamp() - text("INTERVAL '10 seconds'"))
            ).scalar_one()
            bad_event = session.get(Event, bad_event_id)
            bad_event.status = "delivering"
            bad_event.delivery_attempt_count = 1
            bad_event.delivery_generation = 1
            bad_event.delivery_token = uuid.uuid4()
            bad_event.delivery_lease_until = expired_at
            good_event = session.get(Event, good_event_id)
            good_event.delivery_lease_until = session.execute(
                select(func.clock_timestamp() - text("INTERVAL '10 seconds'"))
            ).scalar_one()
            session.commit()

        assert recover_expired_deliveries(
            max_attempts=3,
            uniform=lambda _low, _high: 0,
        ) == 1
        bad_event, bad_attempts = _event_and_attempt(bad_event_id)
        good_event, good_attempts = _event_and_attempt(good_event_id)
        assert bad_event.status == "delivering"
        assert bad_event.delivery_token is not None
        assert bad_attempts == []
        assert good_event.status == "retry_scheduled"
        assert len(good_attempts) == 1
        assert good_attempts[0].outcome == "interrupted"
        assert "missing_in_progress_attempt" in caplog.text
    finally:
        _delete_user(bad_user)
        _delete_user(good_user)


def test_recovery_uses_fresh_database_time_for_each_locked_event() -> None:
    first_user, _, first_event_id = _create_event()
    second_user, _, second_event_id = _create_event()
    first_claim = claim_delivery(first_event_id, max_attempts=3)
    second_claim = claim_delivery(second_event_id, max_attempts=3)
    assert first_claim is not None
    assert second_claim is not None

    with Session(engine) as session:
        first_event = session.get(Event, first_event_id)
        second_event = session.get(Event, second_event_id)
        first_event.delivery_lease_until = session.execute(
            select(func.clock_timestamp() - text("INTERVAL '20 seconds'"))
        ).scalar_one()
        second_event.delivery_lease_until = session.execute(
            select(func.clock_timestamp() - text("INTERVAL '10 seconds'"))
        ).scalar_one()
        session.commit()

    uniform_calls = 0

    def delayed_zero_jitter(_low: float, _high: float) -> float:
        nonlocal uniform_calls
        uniform_calls += 1
        if uniform_calls == 1:
            # This runs after the first event's timestamp is captured and makes
            # reuse of one batch timestamp observable for the second event.
            time.sleep(0.1)
        return 5

    try:
        assert recover_expired_deliveries(
            max_attempts=3,
            retry_base_seconds=10,
            retry_max_seconds=30,
            uniform=delayed_zero_jitter,
        ) == 2

        first_event, first_attempts = _event_and_attempt(first_event_id)
        second_event, second_attempts = _event_and_attempt(second_event_id)
        assert first_event.status == second_event.status == "retry_scheduled"
        assert len(first_attempts) == len(second_attempts) == 1
        first_attempt = first_attempts[0]
        second_attempt = second_attempts[0]
        assert first_attempt.outcome == second_attempt.outcome == "interrupted"
        assert second_attempt.completed_at > first_attempt.completed_at
        for event, attempt in (
            (first_event, first_attempt),
            (second_event, second_attempt),
        ):
            assert event.next_attempt_at == attempt.completed_at + timedelta(seconds=5)
            assert attempt.duration_ms == max(
                0,
                int((attempt.completed_at - attempt.attempted_at).total_seconds() * 1000),
            )
            with Session(engine) as session:
                outbox = session.execute(
                    select(OutboxMessage).where(OutboxMessage.event_id == event.id)
                ).scalar_one()
                assert outbox.next_attempt_at == event.next_attempt_at
    finally:
        _delete_user(first_user)
        _delete_user(second_user)


def test_completion_before_lease_expiry_prevents_later_recovery() -> None:
    user_id, _, event_id = _create_event()
    try:
        claim = claim_delivery(event_id, max_attempts=3, lease_seconds=30)
        assert claim is not None
        assert complete_delivery(
            claim,
            DeliveryResult(outcome="succeeded", duration_ms=1, response_status=200),
        )

        assert recover_expired_deliveries(max_attempts=3) == 0
        event, attempts = _event_and_attempt(event_id)
        assert event.status == "delivered"
        assert event.delivered_at is not None
        assert len(attempts) == 1
        assert attempts[0].outcome == "succeeded"
        assert attempts[0].completed_at is not None
    finally:
        _delete_user(user_id)


def test_completion_races_expired_lease_recovery_with_independent_sessions() -> None:
    user_id, _, event_id = _create_event()
    claim = claim_delivery(event_id, max_attempts=3)
    assert claim is not None
    with Session(engine) as session:
        event = session.get(Event, event_id)
        event.delivery_lease_until = session.execute(
            select(func.clock_timestamp() - text("INTERVAL '10 seconds'"))
        ).scalar_one()
        session.commit()

    barrier = Barrier(2)

    def finish() -> bool:
        barrier.wait(timeout=5)
        return complete_delivery(
            claim,
            DeliveryResult(outcome="succeeded", duration_ms=1, response_status=200),
        )

    def recover() -> int:
        barrier.wait(timeout=5)
        return recover_expired_deliveries(
            max_attempts=3,
            uniform=lambda _low, _high: 0,
        )

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            completion_future = pool.submit(finish)
            recovery_future = pool.submit(recover)
            completion_won = completion_future.result()
            recovered = recovery_future.result()
        if recovered == 0:
            # Recovery uses SKIP LOCKED. If it observed the row locked by completion,
            # its next poll must finalize it after the losing completion releases it.
            recovered += recover_expired_deliveries(
                max_attempts=3,
                uniform=lambda _low, _high: 0,
            )
        assert completion_won is False
        assert recovered == 1
        assert complete_delivery(
            claim,
            DeliveryResult(outcome="succeeded", duration_ms=1, response_status=200),
        ) is False

        event, attempts = _event_and_attempt(event_id)
        assert event.status == "retry_scheduled"
        assert len(attempts) == 1
        assert attempts[0].outcome == "interrupted"
        assert attempts[0].completed_at is not None
        with Session(engine) as session:
            outbox = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_id)
            ).scalar_one()
            assert outbox.status == "pending"
            assert outbox.next_attempt_at == event.next_attempt_at
            assert outbox.claim_token is None
    finally:
        _delete_user(user_id)
