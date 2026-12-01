from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import importlib.util
from pathlib import Path
from threading import Barrier
import uuid

import pytest
from sqlalchemy import event as sqlalchemy_event, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from alembic.migration import MigrationContext
from alembic.operations import Operations

from app.core.config import settings
from app.core.security import encrypt_signing_secret, generate_signing_secret
from app.database import SessionLocal, engine
from app.models import DeliveryAttempt, Endpoint, Event, OutboxMessage, User
from app.schemas.event import EventCreateRequest
from app.services.event_service import ingest_event
from app.services.delivery_service import DeliveryResult
from app.worker import delivery_processor, outbox_dispatcher
from app.worker.event_processor import claim_event, complete_event
from app.worker.outbox_dispatcher import (
    OutboxClaim,
    claim_batch,
    dispatch_once,
    finalize_publish,
    recover_unconsumed_messages,
)
from app.worker.tasks import process_event


def _create_records(event_count: int = 1) -> tuple[uuid.UUID, uuid.UUID, list[uuid.UUID]]:
    user_id = uuid.uuid4()
    endpoint_id = uuid.uuid4()
    event_ids: list[uuid.UUID] = []
    with Session(engine) as session:
        user = User(
            id=user_id,
            email=f"outbox-{uuid.uuid4()}@relayops.dev",
            password_hash="$2b$12$examplehashedpasswordvalue000000000000000000000000",
        )
        session.add(user)
        ciphertext, nonce = encrypt_signing_secret(
            generate_signing_secret(), associated_data=str(endpoint_id).encode("utf-8")
        )
        session.add(
            Endpoint(
                id=endpoint_id,
                user_id=user_id,
                url="https://hooks.example.com/outbox",
                signing_secret_ciphertext=ciphertext,
                signing_secret_nonce=nonce,
            )
        )
        session.flush()
        for number in range(event_count):
            row = Event(
                endpoint_id=endpoint_id,
                event_type=f"outbox.test.{number}",
                payload={"number": number},
            )
            session.add(row)
            session.flush()
            session.add(OutboxMessage(event_id=row.id))
            event_ids.append(row.id)
        session.commit()
    return user_id, endpoint_id, event_ids


def _delete_user(user_id: uuid.UUID) -> None:
    with Session(engine) as session:
        user = session.get(User, user_id)
        if user is not None:
            session.delete(user)
            session.commit()


def test_ingestion_creates_event_and_outbox_in_one_transaction() -> None:
    user_id, endpoint_id, _ = _create_records(event_count=0)
    request = EventCreateRequest(event_type="atomic.test", payload={"ok": True})
    try:
        with SessionLocal() as session:
            user = session.get(User, user_id)
            result = ingest_event(session, user, endpoint_id, request, None)
            event_id = result.id
        with Session(engine) as verify:
            assert verify.get(Event, event_id) is not None
            outbox = verify.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_id)
            ).scalar_one()
            assert outbox.status == "pending"
    finally:
        _delete_user(user_id)


def test_outbox_migration_preserves_and_backfills_existing_pending_events() -> None:
    migration_path = (
        Path(__file__).resolve().parents[1]
        / "alembic"
        / "versions"
        / "8b6d1f4a0c23_create_transactional_outbox.py"
    )
    spec = importlib.util.spec_from_file_location("outbox_migration_test", migration_path)
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    schema = f"outbox_migration_test_{uuid.uuid4().hex}"
    pending_event_id = uuid.uuid4()
    nonpending_event_id = uuid.uuid4()
    with engine.connect() as connection:
        transaction = connection.begin()
        try:
            connection.execute(text(f'CREATE SCHEMA "{schema}"'))
            connection.execute(text(f'SET LOCAL search_path TO "{schema}"'))
            connection.execute(
                text("CREATE TABLE events (id UUID PRIMARY KEY, status VARCHAR(50) NOT NULL)")
            )
            connection.execute(
                text("INSERT INTO events (id, status) VALUES (:pending, 'pending'), (:ready, 'ready_for_delivery')"),
                {"pending": pending_event_id, "ready": nonpending_event_id},
            )
            with Operations.context(MigrationContext.configure(connection)):
                migration.upgrade()
            assert connection.execute(text("SELECT count(*) FROM events")).scalar_one() == 2
            assert connection.execute(text("SELECT count(*) FROM outbox_messages")).scalar_one() == 1
            assert connection.execute(
                text("SELECT event_id FROM outbox_messages")
            ).scalar_one() == pending_event_id
        finally:
            transaction.rollback()


def test_outbox_insert_failure_rolls_back_event() -> None:
    user_id, endpoint_id, _ = _create_records(event_count=0)

    def fail_outbox_insert(_mapper, _connection, _target) -> None:
        raise IntegrityError("forced outbox insert failure", {}, RuntimeError("test"))

    sqlalchemy_event.listen(OutboxMessage, "before_insert", fail_outbox_insert)
    try:
        with SessionLocal() as session:
            user = session.get(User, user_id)
            with pytest.raises(IntegrityError):
                ingest_event(
                    session,
                    user,
                    endpoint_id,
                    EventCreateRequest(event_type="rollback.test", payload={}),
                    None,
                )
        with Session(engine) as verify:
            assert verify.execute(
                select(func.count()).select_from(Event).where(
                    Event.endpoint_id == endpoint_id,
                    Event.event_type == "rollback.test",
                )
            ).scalar_one() == 0
    finally:
        sqlalchemy_event.remove(OutboxMessage, "before_insert", fail_outbox_insert)
        _delete_user(user_id)


def test_multiple_dispatchers_claim_disjoint_rows() -> None:
    user_id, _, event_ids = _create_records(event_count=4)
    barrier = Barrier(2)

    def dispatch_claims(name: str) -> list:
        barrier.wait(timeout=5)
        return claim_batch(dispatcher_id=name, limit=2, event_ids=set(event_ids))

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            first, second = list(pool.map(dispatch_claims, ["dispatcher-a", "dispatcher-b"]))
        first_ids = {claim.event_id for claim in first}
        second_ids = {claim.event_id for claim in second}
        assert first_ids.isdisjoint(second_ids)
        assert first_ids | second_ids == set(event_ids)
    finally:
        _delete_user(user_id)


def test_publish_failure_is_scheduled_and_error_is_sanitized(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user_id, _, event_ids = _create_records()
    secret_error = RuntimeError("redis://user:password@host failed")
    claim_token = uuid.uuid4()
    with Session(engine) as session:
        row = session.execute(
            select(OutboxMessage).where(OutboxMessage.event_id == event_ids[0])
        ).scalar_one()
        row.status = "processing"
        row.claim_token = claim_token
        row.claimed_by = "isolated-test-dispatcher"
        row.lease_expires_at = datetime.now(timezone.utc) + timedelta(minutes=1)
        row.publish_attempts = 1
        outbox_id = row.id
        session.commit()
    claim = OutboxClaim(
        id=outbox_id,
        event_id=event_ids[0],
        claim_token=claim_token,
        publish_attempts=1,
    )
    monkeypatch.setattr(
        outbox_dispatcher,
        "claim_batch",
        lambda _session_factory=SessionLocal: [claim],
    )
    monkeypatch.setattr(
        outbox_dispatcher,
        "recover_unconsumed_messages",
        lambda _session_factory=SessionLocal: 0,
    )

    def unavailable(_event_id: uuid.UUID) -> None:
        raise secret_error

    try:
        assert dispatch_once(
            publish=unavailable,
            recover_deliveries=lambda _session_factory: 0,
        ) == 1
        with Session(engine) as session:
            row = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_ids[0])
            ).scalar_one()
            assert row.status == "pending"
            assert row.publish_attempts == 1
            assert row.next_attempt_at is not None
            assert row.last_error is not None
            assert "password" not in row.last_error
            assert "redis://" not in row.last_error
            assert row.claim_token is None
            assert row.claimed_by is None
            assert row.lease_expires_at is None
    finally:
        _delete_user(user_id)


def test_expired_dispatcher_claim_is_reclaimed_with_new_token() -> None:
    user_id, _, event_ids = _create_records()
    start = datetime.now(timezone.utc)
    try:
        first = claim_batch(
            limit=1, lease_seconds=5, now=start, event_ids=set(event_ids)
        )[0]
        second = claim_batch(
            limit=1,
            lease_seconds=5,
            now=start + timedelta(seconds=6),
            event_ids=set(event_ids),
        )[0]
        assert first.event_id == second.event_id == event_ids[0]
        assert first.claim_token != second.claim_token
        assert finalize_publish(first, succeeded=True) is False
        assert finalize_publish(second, succeeded=True) is True
    finally:
        _delete_user(user_id)


def test_duplicate_publication_after_dispatcher_crash_is_safe() -> None:
    user_id, _, event_ids = _create_records()
    sent: list[uuid.UUID] = []
    start = datetime.now(timezone.utc)
    try:
        first = claim_batch(
            limit=1, lease_seconds=5, now=start, event_ids=set(event_ids)
        )[0]
        # Simulate publish success followed by a dispatcher crash before DB finalization.
        sent.append(first.event_id)
        second = claim_batch(
            limit=1,
            lease_seconds=5,
            now=start + timedelta(seconds=6),
            event_ids=set(event_ids),
        )[0]
        sent.append(second.event_id)
        assert sent == [event_ids[0], event_ids[0]]
        assert finalize_publish(second, succeeded=True)
    finally:
        _delete_user(user_id)


def test_lost_redis_message_is_requeued_from_database_state() -> None:
    user_id, _, event_ids = _create_records()
    old = datetime.now(timezone.utc) - timedelta(seconds=settings.OUTBOX_RECONCILE_AFTER_SECONDS + 2)
    try:
        with Session(engine) as session:
            row = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_ids[0])
            ).scalar_one()
            row.status = "published"
            row.published_at = old
            session.commit()
        assert recover_unconsumed_messages(event_ids=set(event_ids)) == 1
        with Session(engine) as session:
            row = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_ids[0])
            ).scalar_one()
            assert row.status == "pending"
            assert row.published_at is None
    finally:
        _delete_user(user_id)


def test_stale_ready_event_is_rediscovered_after_published_task_loss() -> None:
    user_id, _, event_ids = _create_records()
    now = datetime.now(timezone.utc)
    old = now - timedelta(seconds=settings.OUTBOX_RECONCILE_AFTER_SECONDS + 2)
    try:
        with Session(engine) as session:
            event = session.get(Event, event_ids[0])
            outbox = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_ids[0])
            ).scalar_one()
            event.status = "ready_for_delivery"
            outbox.status = "published"
            outbox.published_at = old
            outbox.next_attempt_at = None
            session.commit()

        assert recover_unconsumed_messages(now=now, event_ids=set(event_ids)) == 1
        with Session(engine) as session:
            event = session.get(Event, event_ids[0])
            outbox = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_ids[0])
            ).scalar_one()
            assert event.status == "ready_for_delivery"
            assert outbox.status == "pending"
            assert outbox.published_at is None
            assert outbox.claim_token is None
            assert outbox.next_attempt_at == now
    finally:
        _delete_user(user_id)


def test_reconciler_never_resets_active_dispatcher_claim_for_ready_event() -> None:
    user_id, _, event_ids = _create_records()
    now = datetime.now(timezone.utc)
    old = now - timedelta(seconds=settings.OUTBOX_RECONCILE_AFTER_SECONDS + 2)
    try:
        with Session(engine) as session:
            event = session.get(Event, event_ids[0])
            outbox = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_ids[0])
            ).scalar_one()
            event.status = "ready_for_delivery"
            outbox.status = "processing"
            outbox.published_at = old
            outbox.claim_token = uuid.uuid4()
            outbox.claimed_by = "active-dispatcher"
            outbox.lease_expires_at = now + timedelta(minutes=1)
            session.commit()

        assert recover_unconsumed_messages(now=now, event_ids=set(event_ids)) == 0
        with Session(engine) as session:
            outbox = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_ids[0])
            ).scalar_one()
            assert outbox.status == "processing"
            assert outbox.claimed_by == "active-dispatcher"
            assert outbox.claim_token is not None
    finally:
        _delete_user(user_id)


def test_reconciler_preserves_future_outbox_due_time() -> None:
    user_id, _, event_ids = _create_records()
    now = datetime.now(timezone.utc)
    future_due = now + timedelta(minutes=2)
    old = now - timedelta(seconds=settings.OUTBOX_RECONCILE_AFTER_SECONDS + 2)
    try:
        with Session(engine) as session:
            event = session.get(Event, event_ids[0])
            outbox = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_ids[0])
            ).scalar_one()
            event.status = "ready_for_delivery"
            outbox.status = "published"
            outbox.published_at = old
            outbox.next_attempt_at = future_due
            session.commit()

        assert recover_unconsumed_messages(now=now, event_ids=set(event_ids)) == 0
        with Session(engine) as session:
            outbox = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_ids[0])
            ).scalar_one()
            assert outbox.status == "published"
            assert outbox.next_attempt_at == future_due
    finally:
        _delete_user(user_id)


def test_stale_ready_event_pauses_while_inactive_and_resumes_after_reactivation() -> None:
    user_id, endpoint_id, event_ids = _create_records()
    now = datetime.now(timezone.utc)
    old = now - timedelta(seconds=settings.OUTBOX_RECONCILE_AFTER_SECONDS + 2)
    try:
        with Session(engine) as session:
            session.get(Endpoint, endpoint_id).is_active = False
            event = session.get(Event, event_ids[0])
            event.status = "ready_for_delivery"
            outbox = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_ids[0])
            ).scalar_one()
            outbox.status = "published"
            outbox.published_at = old
            session.commit()

        assert recover_unconsumed_messages(now=now, event_ids=set(event_ids)) == 0
        with Session(engine) as session:
            outbox = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_ids[0])
            ).scalar_one()
            assert outbox.status == "published"

        with Session(engine) as session:
            session.get(Endpoint, endpoint_id).is_active = True
            session.commit()
        assert recover_unconsumed_messages(now=now, event_ids=set(event_ids)) == 1
        with Session(engine) as session:
            outbox = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_ids[0])
            ).scalar_one()
            assert outbox.status == "pending"
    finally:
        _delete_user(user_id)


def test_soft_deleted_endpoint_does_not_block_ready_event_rediscovery() -> None:
    user_id, endpoint_id, event_ids = _create_records()
    now = datetime.now(timezone.utc)
    old = now - timedelta(seconds=settings.OUTBOX_RECONCILE_AFTER_SECONDS + 2)
    try:
        with Session(engine) as session:
            endpoint = session.get(Endpoint, endpoint_id)
            endpoint.is_active = False
            endpoint.deleted_at = now
            event = session.get(Event, event_ids[0])
            event.status = "ready_for_delivery"
            outbox = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_ids[0])
            ).scalar_one()
            outbox.status = "published"
            outbox.published_at = old
            session.commit()

        assert recover_unconsumed_messages(now=now, event_ids=set(event_ids)) == 1
    finally:
        _delete_user(user_id)


def test_reconciler_and_dispatcher_claim_race_preserves_outbox_invariants() -> None:
    user_id, _, event_ids = _create_records()
    now = datetime.now(timezone.utc)
    old = now - timedelta(seconds=settings.OUTBOX_RECONCILE_AFTER_SECONDS + 2)
    with Session(engine) as session:
        event = session.get(Event, event_ids[0])
        outbox = session.execute(
            select(OutboxMessage).where(OutboxMessage.event_id == event_ids[0])
        ).scalar_one()
        event.status = "ready_for_delivery"
        outbox.status = "published"
        outbox.published_at = old
        session.commit()

    barrier = Barrier(2)

    def reconcile() -> int:
        barrier.wait(timeout=5)
        return recover_unconsumed_messages(now=now, event_ids=set(event_ids))

    def dispatch_claim() -> list:
        barrier.wait(timeout=5)
        return claim_batch(
            dispatcher_id="racing-dispatcher", now=now, event_ids=set(event_ids)
        )

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            recovery_future = pool.submit(reconcile)
            claim_future = pool.submit(dispatch_claim)
            recovery_future.result(timeout=10)
            claims = claim_future.result(timeout=10)

        with Session(engine) as session:
            event = session.get(Event, event_ids[0])
            outbox = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_ids[0])
            ).scalar_one()
            assert event.status == "ready_for_delivery"
            assert outbox.status in {"pending", "processing"}
            if outbox.status == "processing":
                assert outbox.claim_token is not None
                assert outbox.claimed_by == "racing-dispatcher"
                assert len(claims) == 1
            else:
                assert outbox.claim_token is None
                assert outbox.claimed_by is None
                assert claims == []
    finally:
        _delete_user(user_id)


def test_dispatcher_invokes_delivery_recovery_before_publishing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called: list[bool] = []

    def recover(_session_factory) -> int:
        called.append(True)
        return 0

    monkeypatch.setattr(outbox_dispatcher, "claim_batch", lambda _factory=SessionLocal: [])
    monkeypatch.setattr(
        outbox_dispatcher,
        "recover_unconsumed_messages",
        lambda _factory=SessionLocal: 0,
    )
    assert dispatch_once(recover_deliveries=recover) == 0
    assert called == [True]


def test_dispatcher_recovers_expired_worker_claim() -> None:
    user_id, _, event_ids = _create_records()
    started = datetime.now(timezone.utc)
    try:
        token = claim_event(event_ids[0], now=started, lease_seconds=5)
        assert token is not None
        with Session(engine) as session:
            outbox = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_ids[0])
            ).scalar_one()
            outbox.status = "published"
            outbox.published_at = started
            session.commit()

        recovered_at = started + timedelta(seconds=6)
        assert recover_unconsumed_messages(
            now=recovered_at, grace_seconds=1, event_ids=set(event_ids)
        ) == 1
        with Session(engine) as session:
            stored_event = session.get(Event, event_ids[0])
            stored_outbox = session.execute(
                select(OutboxMessage).where(OutboxMessage.event_id == event_ids[0])
            ).scalar_one()
            assert stored_event.status == "pending"
            assert stored_event.processing_token is None
            assert stored_event.processing_lease_until is None
            assert stored_outbox.status == "pending"
            assert stored_outbox.next_attempt_at == recovered_at
    finally:
        _delete_user(user_id)


def test_worker_lease_recovers_crashes_and_duplicate_execution_is_safe() -> None:
    user_id, _, event_ids = _create_records()
    now = datetime.now(timezone.utc)
    event_id = event_ids[0]
    try:
        first_token = claim_event(event_id, now=now, lease_seconds=10)
        assert first_token is not None
        assert claim_event(event_id, now=now + timedelta(seconds=5), lease_seconds=10) is None
        recovered_token = claim_event(event_id, now=now + timedelta(seconds=11), lease_seconds=10)
        assert recovered_token is not None and recovered_token != first_token
        assert complete_event(event_id, first_token) is False
        assert complete_event(event_id, recovered_token) is True
        assert claim_event(event_id) is None

        with Session(engine) as session:
            row = session.get(Event, event_id)
            assert row.status == "ready_for_delivery"
            assert row.processing_token is None
            assert row.processing_started_at is None
            assert row.processing_lease_until is None
            assert row.ready_at is not None
            assert session.execute(
                select(func.count()).select_from(DeliveryAttempt).where(
                    DeliveryAttempt.event_id == event_id
                )
            ).scalar_one() == 0
    finally:
        _delete_user(user_id)


def test_worker_task_is_safe_to_redeliver_with_delivery_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user_id, _, event_ids = _create_records()
    monkeypatch.setattr(
        delivery_processor,
        "resolve_and_validate_destination",
        lambda _url: object(),
    )
    monkeypatch.setattr(
        delivery_processor,
        "deliver_webhook",
        lambda *_args, **_kwargs: DeliveryResult("succeeded", 1, response_status=204),
    )
    try:
        result = process_event.apply(args=[str(event_ids[0])], throw=True)
        redelivered = process_event.apply(args=[str(event_ids[0])], throw=True)
        assert result.state == "SUCCESS"
        assert redelivered.state == "SUCCESS"
        with Session(engine) as session:
            assert session.get(Event, event_ids[0]).status == "delivered"
            assert session.execute(
                select(func.count()).select_from(DeliveryAttempt).where(
                    DeliveryAttempt.event_id == event_ids[0]
                )
            ).scalar_one() == 1
    finally:
        _delete_user(user_id)
