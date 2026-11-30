"""add outbound delivery lifecycle foundation

Revision ID: b6d3e2a91c74
Revises: aa17c94f80d3
Create Date: 2026-11-30

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "b6d3e2a91c74"
down_revision: Union[str, Sequence[str], None] = "aa17c94f80d3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "events",
        sa.Column("delivery_attempt_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
    )
    op.add_column("events", sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("events", sa.Column("delivery_token", postgresql.UUID(as_uuid=True), nullable=True))
    op.add_column(
        "events",
        sa.Column("delivery_generation", sa.Integer(), server_default=sa.text("0"), nullable=False),
    )
    op.add_column("events", sa.Column("delivery_lease_until", sa.DateTime(timezone=True), nullable=True))
    op.add_column("events", sa.Column("delivered_at", sa.DateTime(timezone=True), nullable=True))

    # Preserve monotonically increasing attempt numbers when historical rows exist.
    op.execute(
        "UPDATE events AS e SET delivery_attempt_count = COALESCE(("
        "SELECT MAX(da.attempt_number) FROM delivery_attempts AS da WHERE da.event_id = e.id"
        "), 0)"
    )

    op.add_column(
        "delivery_attempts",
        sa.Column("outcome", sa.String(length=32), nullable=True),
    )
    op.add_column("delivery_attempts", sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("delivery_attempts", sa.Column("duration_ms", sa.Integer(), nullable=True))
    op.add_column("delivery_attempts", sa.Column("error_class", sa.String(length=64), nullable=True))
    op.add_column("delivery_attempts", sa.Column("error_summary", sa.String(length=500), nullable=True))

    # Existing attempts predate delivery outcomes; do not infer success from status codes.
    op.execute("UPDATE delivery_attempts SET outcome = 'legacy', completed_at = attempted_at")
    op.alter_column("delivery_attempts", "outcome", nullable=False)

    op.create_check_constraint(
        op.f("ck_events_status_valid"),
        "events",
        "status IN ('pending', 'processing', 'ready_for_delivery', 'delivering', "
        "'retry_scheduled', 'delivered', 'failed_permanently')",
    )
    op.create_check_constraint(
        op.f("ck_events_delivery_attempt_count_nonnegative"),
        "events",
        "delivery_attempt_count >= 0",
    )
    op.create_check_constraint(
        op.f("ck_events_delivery_generation_nonnegative"), "events", "delivery_generation >= 0"
    )
    op.create_check_constraint(
        op.f("ck_events_delivery_claim_fields_match_status"),
        "events",
        "(status = 'delivering' AND delivery_token IS NOT NULL AND delivery_lease_until IS NOT NULL) OR "
        "(status <> 'delivering' AND delivery_token IS NULL AND delivery_lease_until IS NULL)",
    )
    op.create_check_constraint(
        op.f("ck_delivery_attempts_outcome_valid"),
        "delivery_attempts",
        "outcome IN ('in_progress', 'succeeded', 'retryable_failure', "
        "'permanent_failure', 'interrupted', 'legacy')",
    )
    op.create_check_constraint(
        op.f("ck_delivery_attempts_duration_nonnegative"),
        "delivery_attempts",
        "duration_ms IS NULL OR duration_ms >= 0",
    )
    op.create_check_constraint(
        op.f("ck_delivery_attempts_completion_matches_outcome"),
        "delivery_attempts",
        "(outcome = 'in_progress' AND completed_at IS NULL) OR "
        "(outcome IN ('succeeded', 'retryable_failure', 'permanent_failure', "
        "'interrupted', 'legacy') AND completed_at IS NOT NULL)",
    )
    op.create_index(
        "ix_events_due_retries",
        "events",
        ["next_attempt_at"],
        postgresql_where=sa.text("status = 'retry_scheduled'"),
    )
    op.create_index(
        "ix_events_expired_delivery_leases",
        "events",
        ["delivery_lease_until"],
        postgresql_where=sa.text("status = 'delivering'"),
    )
    op.create_index(
        "uq_delivery_attempts_one_in_progress",
        "delivery_attempts",
        ["event_id"],
        unique=True,
        postgresql_where=sa.text("outcome = 'in_progress'"),
    )


def downgrade() -> None:
    # Older application code treats events outside the Stage 4 states as unknown and
    # could strand or mis-handle them. In particular, mapping delivered to a deliverable
    # state could cause duplicate external effects, so refuse rather than rewrite states.
    connection = op.get_bind()
    stage_5_event = connection.execute(
        sa.text(
            "SELECT id, status FROM events WHERE status IN "
            "('delivering', 'retry_scheduled', 'delivered', 'failed_permanently') LIMIT 1"
        )
    ).first()
    if stage_5_event is not None:
        raise RuntimeError(
            "Refusing Stage 5B.1 downgrade: event "
            f"{stage_5_event.id} is in state {stage_5_event.status!r}. "
            "Resolve or export Stage 5 delivery state before downgrading; events and attempts were not changed."
        )
    stage_5_attempt = connection.execute(
        sa.text("SELECT id, outcome FROM delivery_attempts WHERE outcome <> 'legacy' LIMIT 1")
    ).first()
    if stage_5_attempt is not None:
        raise RuntimeError(
            "Refusing Stage 5B.1 downgrade: delivery attempt "
            f"{stage_5_attempt.id} has outcome {stage_5_attempt.outcome!r}. "
            "Resolve or export Stage 5 delivery history before downgrading; events and attempts were not changed."
        )

    # For safe Stage 4-only data, records remain but Stage 5 metadata is discarded:
    # event allocation counters, retry/lease/token/generation/delivery timestamps, and
    # attempt outcomes/completion/duration/error metadata. Legacy attempt rows remain.
    op.drop_index("uq_delivery_attempts_one_in_progress", table_name="delivery_attempts")
    op.drop_index("ix_events_expired_delivery_leases", table_name="events")
    op.drop_index("ix_events_due_retries", table_name="events")
    op.drop_constraint(op.f("ck_delivery_attempts_completion_matches_outcome"), "delivery_attempts", type_="check")
    op.drop_constraint(op.f("ck_delivery_attempts_duration_nonnegative"), "delivery_attempts", type_="check")
    op.drop_constraint(op.f("ck_delivery_attempts_outcome_valid"), "delivery_attempts", type_="check")
    op.drop_constraint(op.f("ck_events_delivery_claim_fields_match_status"), "events", type_="check")
    op.drop_constraint(op.f("ck_events_delivery_generation_nonnegative"), "events", type_="check")
    op.drop_constraint(op.f("ck_events_delivery_attempt_count_nonnegative"), "events", type_="check")
    op.drop_constraint(op.f("ck_events_status_valid"), "events", type_="check")
    op.drop_column("delivery_attempts", "error_summary")
    op.drop_column("delivery_attempts", "error_class")
    op.drop_column("delivery_attempts", "duration_ms")
    op.drop_column("delivery_attempts", "completed_at")
    op.drop_column("delivery_attempts", "outcome")
    op.drop_column("events", "delivered_at")
    op.drop_column("events", "delivery_lease_until")
    op.drop_column("events", "delivery_generation")
    op.drop_column("events", "delivery_token")
    op.drop_column("events", "next_attempt_at")
    op.drop_column("events", "delivery_attempt_count")
