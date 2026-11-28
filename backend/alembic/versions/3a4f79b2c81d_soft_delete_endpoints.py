"""soft delete endpoints to preserve event history

Revision ID: 3a4f79b2c81d
Revises: 6e3d9a1c2f40
Create Date: 2026-11-28

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "3a4f79b2c81d"
down_revision: Union[str, Sequence[str], None] = "6e3d9a1c2f40"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("endpoints", sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column("endpoints", "deleted_at")
