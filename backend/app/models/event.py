from datetime import datetime
from typing import TYPE_CHECKING, Any
import uuid

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Integer, String, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base

if TYPE_CHECKING:
    from app.models.delivery_attempt import DeliveryAttempt
    from app.models.endpoint import Endpoint
    from app.models.outbox_message import OutboxMessage


class Event(Base):
    """Webhook event queued for delivery to a target endpoint.

    ``delivery_attempt_count`` is the highest durably allocated attempt number.
    A delivery claim increments it under the event row lock and allocates the
    next number as ``delivery_attempt_count + 1``; it is not a row count.
    """

    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint(
            "endpoint_id", "idempotency_key", name="uq_events_endpoint_idempotency_key"
        ),
        CheckConstraint(
            "status IN ('pending', 'processing', 'ready_for_delivery', 'delivering', "
            "'retry_scheduled', 'delivered', 'failed_permanently')",
            name="status_valid",
        ),
        CheckConstraint("delivery_attempt_count >= 0", name="delivery_attempt_count_nonnegative"),
        CheckConstraint("delivery_generation >= 0", name="delivery_generation_nonnegative"),
        CheckConstraint(
            "(status = 'delivering' AND delivery_token IS NOT NULL AND delivery_lease_until IS NOT NULL) OR "
            "(status <> 'delivering' AND delivery_token IS NULL AND delivery_lease_until IS NULL)",
            name="delivery_claim_fields_match_status",
        ),
        Index(
            "ix_events_due_retries",
            "next_attempt_at",
            postgresql_where=text("status = 'retry_scheduled'"),
        ),
        Index(
            "ix_events_expired_delivery_leases",
            "delivery_lease_until",
            postgresql_where=text("status = 'delivering'"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    endpoint_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("endpoints.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    event_type: Mapped[str] = mapped_column(
        String(255),
        index=True,
        nullable=False,
    )
    payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB,
        nullable=False,
    )
    status: Mapped[str] = mapped_column(
        String(50),
        default="pending",
        server_default=text("'pending'"),
        index=True,
        nullable=False,
    )
    idempotency_key: Mapped[str | None] = mapped_column(String(255), nullable=True)
    request_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    processing_token: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    processing_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    processing_lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ready_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    delivery_attempt_count: Mapped[int] = mapped_column(
        Integer, default=0, server_default=text("0"), nullable=False
    )
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    delivery_token: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    delivery_generation: Mapped[int] = mapped_column(
        Integer, default=0, server_default=text("0"), nullable=False
    )
    delivery_lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    endpoint: Mapped["Endpoint"] = relationship(back_populates="events")
    delivery_attempts: Mapped[list["DeliveryAttempt"]] = relationship(
        back_populates="event",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    outbox_message: Mapped["OutboxMessage | None"] = relationship(
        back_populates="event",
        uselist=False,
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
