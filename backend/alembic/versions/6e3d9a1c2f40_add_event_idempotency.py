"""add event idempotency fields

Revision ID: 6e3d9a1c2f40
Revises: c0e1530c4715
Create Date: 2026-11-28

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "6e3d9a1c2f40"
down_revision: Union[str, Sequence[str], None] = "c0e1530c4715"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Nullable additions preserve all existing event rows. PostgreSQL permits
    # multiple NULL values in this unique constraint, so legacy/non-idempotent
    # events and requests without a key remain valid.
    op.add_column("events", sa.Column("idempotency_key", sa.String(length=255), nullable=True))
    op.add_column("events", sa.Column("request_hash", sa.String(length=64), nullable=True))
    op.create_unique_constraint(
        "uq_events_endpoint_idempotency_key",
        "events",
        ["endpoint_id", "idempotency_key"],
    )


def downgrade() -> None:
    op.drop_constraint("uq_events_endpoint_idempotency_key", "events", type_="unique")
    op.drop_column("events", "request_hash")
    op.drop_column("events", "idempotency_key")
