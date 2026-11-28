from datetime import datetime
import uuid

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.url_validation import validate_webhook_url


class EndpointCreateRequest(BaseModel):
    """Request payload for creating a webhook endpoint."""

    url: str = Field(..., min_length=1, max_length=2048)
    description: str | None = Field(default=None, max_length=500)
    is_active: bool = True

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        return validate_webhook_url(value)


class EndpointUpdateRequest(BaseModel):
    """Request payload for partially updating a webhook endpoint."""

    url: str | None = Field(default=None, min_length=1, max_length=2048)
    description: str | None = Field(default=None, max_length=500)
    is_active: bool | None = None

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_webhook_url(value)


class EndpointResponse(BaseModel):
    """Public webhook endpoint representation (never exposes signing secrets)."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID
    url: str
    description: str | None
    is_active: bool
    created_at: datetime


class EndpointCreateResponse(EndpointResponse):
    """Response returned once upon endpoint creation, including the plaintext secret."""

    signing_secret: str


class EndpointSecretResponse(BaseModel):
    """Response returned when deliberately rotating an endpoint signing secret."""

    id: uuid.UUID
    signing_secret: str
