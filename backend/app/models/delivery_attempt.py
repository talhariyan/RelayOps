from datetime import datetime
from typing import TYPE_CHECKING
import uuid

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base

if TYPE_CHECKING:
    from app.models.event import Event


class DeliveryAttempt(Base):
    """One attempt allocated by a durable delivery claim.

    New delivery code must set ``outcome='in_progress'`` explicitly; ``legacy``
    is reserved for rows backfilled from the pre-delivery schema.
    """

    __tablename__ = "delivery_attempts"
    __table_args__ = (
        CheckConstraint("attempt_number >= 1", name="attempt_number_positive"),
        UniqueConstraint("event_id", "attempt_number", name="uq_delivery_attempts_event_attempt"),
        CheckConstraint(
            "outcome IN ('in_progress', 'succeeded', 'retryable_failure', "
            "'permanent_failure', 'interrupted', 'legacy')",
            name="outcome_valid",
        ),
        CheckConstraint("duration_ms IS NULL OR duration_ms >= 0", name="duration_nonnegative"),
        CheckConstraint(
            "(outcome = 'in_progress' AND completed_at IS NULL) OR "
            "(outcome IN ('succeeded', 'retryable_failure', 'permanent_failure', "
            "'interrupted', 'legacy') AND completed_at IS NOT NULL)",
            name="completion_matches_outcome",
        ),
        Index(
            "uq_delivery_attempts_one_in_progress",
            "event_id",
            unique=True,
            postgresql_where=text("outcome = 'in_progress'"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    event_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("events.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    attempt_number: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
    )
    response_status: Mapped[int | None] = mapped_column(
        Integer,
        nullable=True,
    )
    response_body: Mapped[str | None] = mapped_column(
        Text,
        nullable=True,
    )
    attempted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_class: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_summary: Mapped[str | None] = mapped_column(String(500), nullable=True)

    event: Mapped["Event"] = relationship(back_populates="delivery_attempts")
