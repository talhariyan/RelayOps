from datetime import datetime
import uuid
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class EventCreateRequest(BaseModel):
    """Validated event submitted for asynchronous delivery."""

    event_type: str = Field(..., min_length=1, max_length=255)
    payload: dict[str, Any]

    @field_validator("event_type")
    @classmethod
    def validate_event_type(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("event_type must not be empty")
        return value


class EventAcceptedResponse(BaseModel):
    """Public receipt for an accepted event."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    endpoint_id: uuid.UUID
    event_type: str
    status: str
    created_at: datetime
