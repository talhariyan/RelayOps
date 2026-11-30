"""PostgreSQL integration coverage for the additive delivery migration."""

import importlib.util
from pathlib import Path
import uuid

from alembic.migration import MigrationContext
from alembic.operations import Operations
import pytest
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from app.database import engine


MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "b6d3e2a91c74_add_delivery_lifecycle_foundation.py"
)
PREVIOUS_REVISION = "aa17c94f80d3"


def _load_migration():
    spec = importlib.util.spec_from_file_location("delivery_foundation_migration", MIGRATION_PATH)
    migration = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(migration)
    return migration


def _assert_statement_violates_constraint(connection, statement, parameters=None) -> None:
    with pytest.raises(IntegrityError):
        with connection.begin_nested():
            connection.execute(text(statement), parameters or {})


def test_delivery_migration_upgrade_constraints_and_safe_downgrade() -> None:
    migration = _load_migration()
    assert migration.down_revision == PREVIOUS_REVISION

    schema = f"delivery_migration_test_{uuid.uuid4().hex}"
    event_id = uuid.uuid4()
    second_event_id = uuid.uuid4()
    attempt_ids = [uuid.uuid4() for _ in range(3)]

    with engine.connect() as connection:
        transaction = connection.begin()
        try:
            connection.execute(text(f'CREATE SCHEMA "{schema}"'))
            connection.execute(text(f'SET LOCAL search_path TO "{schema}"'))
            # This is the populated Stage 4 predecessor schema shape, including the
            # original attempt-number constraints and processing fields.
            connection.execute(
                text(
                    "CREATE TABLE events ("
                    "id UUID PRIMARY KEY, status VARCHAR(50) NOT NULL, "
                    "processing_token UUID NULL, processing_started_at TIMESTAMPTZ NULL, "
                    "processing_lease_until TIMESTAMPTZ NULL, ready_at TIMESTAMPTZ NULL, "
                    "CONSTRAINT ck_events_processing_claim_fields CHECK ("
                    "(status = 'processing' AND processing_token IS NOT NULL "
                    "AND processing_started_at IS NOT NULL AND processing_lease_until IS NOT NULL) OR "
                    "(status <> 'processing' AND processing_token IS NULL "
                    "AND processing_started_at IS NULL AND processing_lease_until IS NULL)))"
                )
            )
            connection.execute(
                text(
                    "CREATE TABLE delivery_attempts ("
                    "id UUID PRIMARY KEY, event_id UUID NOT NULL REFERENCES events(id), "
                    "attempt_number INTEGER NOT NULL CHECK (attempt_number >= 1), "
                    "attempted_at TIMESTAMPTZ NOT NULL, response_status INTEGER NULL, "
                    "response_body TEXT NULL, UNIQUE (event_id, attempt_number))"
                )
            )
            connection.execute(
                text("INSERT INTO events (id, status) VALUES (:id, 'ready_for_delivery'), (:id2, 'pending')"),
                {"id": event_id, "id2": second_event_id},
            )
            connection.execute(
                text(
                    "INSERT INTO delivery_attempts (id, event_id, attempt_number, attempted_at, response_status) "
                    "VALUES (:id1, :event, 1, TIMESTAMPTZ '2026-01-01 00:00:01+00', 500), "
                    "(:id2, :event, 2, TIMESTAMPTZ '2026-01-01 00:00:02+00', 500), "
                    "(:id4, :event, 4, TIMESTAMPTZ '2026-01-01 00:00:04+00', 200)"
                ),
                {"id1": attempt_ids[0], "id2": attempt_ids[1], "id4": attempt_ids[2], "event": event_id},
            )

            with Operations.context(MigrationContext.configure(connection)):
                migration.upgrade()

            assert connection.execute(
                text("SELECT delivery_attempt_count FROM events WHERE id = :id"), {"id": event_id}
            ).scalar_one() == 4  # highest allocated number, not COUNT(*) (3)
            assert connection.execute(
                text("SELECT delivery_attempt_count FROM events WHERE id = :id"), {"id": second_event_id}
            ).scalar_one() == 0
            legacy_rows = connection.execute(
                text(
                    "SELECT id, attempt_number, outcome, completed_at, attempted_at "
                    "FROM delivery_attempts WHERE event_id = :id ORDER BY attempt_number"
                ),
                {"id": event_id},
            ).all()
            assert [row.attempt_number for row in legacy_rows] == [1, 2, 4]
            assert [row.id for row in legacy_rows] == attempt_ids
            assert all(row.outcome == "legacy" for row in legacy_rows)
            assert all(row.completed_at == row.attempted_at for row in legacy_rows)
            assert connection.execute(text("SELECT count(*) FROM events")).scalar_one() == 2
            assert connection.execute(text("SELECT count(*) FROM delivery_attempts")).scalar_one() == 3

            event_constraints = {item["name"] for item in inspect(connection).get_check_constraints("events")}
            attempt_constraints = {
                item["name"] for item in inspect(connection).get_check_constraints("delivery_attempts")
            }
            assert "ck_events_status_valid" in event_constraints
            assert "ck_events_delivery_attempt_count_nonnegative" in event_constraints
            assert "ck_events_delivery_generation_nonnegative" in event_constraints
            assert "ck_events_delivery_claim_fields_match_status" in event_constraints
            assert "ck_delivery_attempts_outcome_valid" in attempt_constraints
            assert "ck_delivery_attempts_duration_nonnegative" in attempt_constraints
            assert "ck_delivery_attempts_completion_matches_outcome" in attempt_constraints

            indexes = {
                item["name"]: item
                for table_name in ("events", "delivery_attempts")
                for item in inspect(connection).get_indexes(table_name)
            }
            assert "ix_events_due_retries" in indexes
            assert "ix_events_expired_delivery_leases" in indexes
            assert "uq_delivery_attempts_one_in_progress" in indexes

            # Enforce completed_at semantics for all supported outcomes.
            _assert_statement_violates_constraint(
                connection,
                "INSERT INTO delivery_attempts (id, event_id, attempt_number, attempted_at, outcome, completed_at) "
                "VALUES (:id, :event, 5, now(), 'succeeded', NULL)",
                {"id": uuid.uuid4(), "event": event_id},
            )
            _assert_statement_violates_constraint(
                connection,
                "INSERT INTO delivery_attempts (id, event_id, attempt_number, attempted_at, outcome, completed_at) "
                "VALUES (:id, :event, 5, now(), 'in_progress', now())",
                {"id": uuid.uuid4(), "event": event_id},
            )
            # A durable in-progress claim is allowed once; a second for the event is not.
            connection.execute(
                text(
                    "INSERT INTO delivery_attempts (id, event_id, attempt_number, attempted_at, outcome) "
                    "VALUES (:id, :event, 5, now(), 'in_progress')"
                ),
                {"id": uuid.uuid4(), "event": event_id},
            )
            _assert_statement_violates_constraint(
                connection,
                "INSERT INTO delivery_attempts (id, event_id, attempt_number, attempted_at, outcome) "
                "VALUES (:id, :event, 6, now(), 'in_progress')",
                {"id": uuid.uuid4(), "event": event_id},
            )
            _assert_statement_violates_constraint(
                connection,
                "UPDATE events SET status = 'delivering' WHERE id = :id",
                {"id": second_event_id},
            )
            _assert_statement_violates_constraint(
                connection,
                "UPDATE events SET delivery_attempt_count = -1 WHERE id = :id",
                {"id": second_event_id},
            )
            _assert_statement_violates_constraint(
                connection,
                "UPDATE events SET delivery_generation = -1 WHERE id = :id",
                {"id": second_event_id},
            )
            _assert_statement_violates_constraint(
                connection,
                "UPDATE events SET status = 'unknown_state' WHERE id = :id",
                {"id": second_event_id},
            )
            _assert_statement_violates_constraint(
                connection,
                "UPDATE delivery_attempts SET duration_ms = -1 WHERE id = :id",
                {"id": attempt_ids[0]},
            )
            _assert_statement_violates_constraint(
                connection,
                "INSERT INTO delivery_attempts (id, event_id, attempt_number, attempted_at, outcome, completed_at) "
                "VALUES (:id, :event, 4, now(), 'legacy', now())",
                {"id": uuid.uuid4(), "event": event_id},
            )

            # A Stage 5 state must make downgrade fail before any schema/data changes.
            connection.execute(text("UPDATE events SET status = 'delivered' WHERE id = :id"), {"id": event_id})
            with Operations.context(MigrationContext.configure(connection)):
                with pytest.raises(RuntimeError, match="Refusing Stage 5B.1 downgrade"):
                    migration.downgrade()
            assert connection.execute(text("SELECT status FROM events WHERE id = :id"), {"id": event_id}).scalar_one() == "delivered"
            assert connection.execute(text("SELECT count(*) FROM delivery_attempts")).scalar_one() == 4

            # This test then models an operator restoring Stage 4-compatible state and
            # verifies new attempt outcomes also prevent a metadata-losing downgrade.
            connection.execute(text("UPDATE events SET status = 'ready_for_delivery' WHERE id = :id"), {"id": event_id})
            connection.execute(
                text("UPDATE delivery_attempts SET outcome = 'succeeded' WHERE id = :id"),
                {"id": attempt_ids[2]},
            )
            with Operations.context(MigrationContext.configure(connection)):
                with pytest.raises(RuntimeError, match="Refusing Stage 5B.1 downgrade"):
                    migration.downgrade()
            connection.execute(
                text("UPDATE delivery_attempts SET outcome = 'legacy', completed_at = attempted_at")
            )
            # Safe only after all records are back to the legacy semantics.
            connection.execute(
                text("UPDATE events SET status = 'ready_for_delivery' WHERE id = :id"), {"id": event_id}
            )
            with Operations.context(MigrationContext.configure(connection)):
                migration.downgrade()

            event_columns = {column["name"] for column in inspect(connection).get_columns("events")}
            attempt_columns = {column["name"] for column in inspect(connection).get_columns("delivery_attempts")}
            assert "delivery_attempt_count" not in event_columns
            assert "delivery_token" not in event_columns
            assert "outcome" not in attempt_columns
            assert "completed_at" not in attempt_columns
            assert connection.execute(text("SELECT count(*) FROM events")).scalar_one() == 2
            assert connection.execute(text("SELECT count(*) FROM delivery_attempts")).scalar_one() == 4
        finally:
            transaction.rollback()
