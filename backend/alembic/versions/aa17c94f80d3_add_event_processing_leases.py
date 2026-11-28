"""add event processing lease and ready state fields

Revision ID: aa17c94f80d3
Revises: 8b6d1f4a0c23
Create Date: 2026-11-28

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "aa17c94f80d3"
down_revision: Union[str, Sequence[str], None] = "8b6d1f4a0c23"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("events", sa.Column("processing_token", postgresql.UUID(as_uuid=True), nullable=True))
    op.add_column("events", sa.Column("processing_started_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("events", sa.Column("processing_lease_until", sa.DateTime(timezone=True), nullable=True))
    op.add_column("events", sa.Column("ready_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index(
        "ix_events_processing_lease",
        "events",
        ["processing_lease_until"],
        postgresql_where=sa.text("status = 'processing'"),
    )
    op.create_check_constraint(
        op.f("ck_events_processing_claim_fields"),
        "events",
        "(status = 'processing' AND processing_token IS NOT NULL "
        "AND processing_started_at IS NOT NULL AND processing_lease_until IS NOT NULL) OR "
        "(status <> 'processing' AND processing_token IS NULL "
        "AND processing_started_at IS NULL AND processing_lease_until IS NULL)",
    )


def downgrade() -> None:
    op.execute(
        "UPDATE events SET status = 'pending', ready_at = NULL, "
        "processing_token = NULL, processing_started_at = NULL, "
        "processing_lease_until = NULL "
        "WHERE status IN ('processing', 'ready_for_delivery')"
    )
    op.drop_constraint("ck_events_processing_claim_fields", "events", type_="check")
    op.drop_index("ix_events_processing_lease", table_name="events")
    op.drop_column("events", "ready_at")
    op.drop_column("events", "processing_lease_until")
    op.drop_column("events", "processing_started_at")
    op.drop_column("events", "processing_token")
