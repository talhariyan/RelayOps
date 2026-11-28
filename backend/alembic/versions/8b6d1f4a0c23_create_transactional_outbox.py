"""create transactional outbox and queue existing pending events

Revision ID: 8b6d1f4a0c23
Revises: 3a4f79b2c81d
Create Date: 2026-11-28

"""
from typing import Sequence, Union
import uuid

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "8b6d1f4a0c23"
down_revision: Union[str, Sequence[str], None] = "3a4f79b2c81d"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "outbox_messages",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("status", sa.String(length=16), server_default=sa.text("'pending'"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("publish_attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("claim_token", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("claimed_by", sa.String(length=255), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.String(length=500), nullable=True),
        sa.CheckConstraint(
            "status IN ('pending', 'processing', 'published')",
            name=op.f("ck_outbox_messages_status_valid"),
        ),
        sa.CheckConstraint(
            "publish_attempts >= 0",
            name=op.f("ck_outbox_messages_publish_attempts_nonnegative"),
        ),
        sa.CheckConstraint(
            "(status = 'processing' AND claim_token IS NOT NULL "
            "AND claimed_by IS NOT NULL AND lease_expires_at IS NOT NULL) OR "
            "(status <> 'processing' AND claim_token IS NULL "
            "AND claimed_by IS NULL AND lease_expires_at IS NULL)",
            name=op.f("ck_outbox_messages_claim_fields_match_status"),
        ),
        sa.ForeignKeyConstraint(["event_id"], ["events.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_outbox_messages")),
        sa.UniqueConstraint("event_id", name="uq_outbox_messages_event_id"),
    )
    op.create_index(
        "ix_outbox_pending_schedule",
        "outbox_messages",
        ["next_attempt_at", "created_at"],
        postgresql_where=sa.text("status = 'pending'"),
    )
    op.create_index(
        "ix_outbox_expired_claims",
        "outbox_messages",
        ["lease_expires_at"],
        postgresql_where=sa.text("status = 'processing'"),
    )

    # Stage 3 events predate the outbox. Queue every still-pending event so
    # deployment does not strand accepted work at the migration boundary.
    bind = op.get_bind()
    event_ids = bind.execute(
        sa.text("SELECT id FROM events WHERE status = 'pending'")
    ).scalars().all()
    table = sa.table(
        "outbox_messages",
        sa.column("id", postgresql.UUID(as_uuid=True)),
        sa.column("event_id", postgresql.UUID(as_uuid=True)),
    )
    op.bulk_insert(
        table,
        [{"id": uuid.uuid4(), "event_id": event_id} for event_id in event_ids],
    )


def downgrade() -> None:
    op.drop_index("ix_outbox_expired_claims", table_name="outbox_messages")
    op.drop_index("ix_outbox_pending_schedule", table_name="outbox_messages")
    op.drop_table("outbox_messages")
