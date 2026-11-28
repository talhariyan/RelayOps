import json
from typing import NoReturn
import uuid

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import settings
from app.database import get_db
from app.models import User
from app.schemas.event import EventAcceptedResponse, EventCreateRequest
from app.services.event_service import (
    EventEndpointNotFoundError,
    IdempotencyConflictError,
    InactiveEndpointError,
    ingest_event,
)

router = APIRouter(prefix="/api/v1/endpoints", tags=["Events"])


async def _read_bounded_body(request: Request, limit: int) -> bytes:
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Event payload exceeds the configured size limit",
            )
        body.extend(chunk)
    return bytes(body)


def _reject_non_json_constant(value: str) -> NoReturn:
    raise ValueError(f"Invalid JSON constant: {value}")


@router.post(
    "/{endpoint_id}/events",
    response_model=EventAcceptedResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def create_event(
    endpoint_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key", max_length=255),
) -> EventAcceptedResponse:
    """Accept and persist an event without attempting outbound delivery."""
    if idempotency_key is not None:
        idempotency_key = idempotency_key.strip()
        if not idempotency_key:
            raise HTTPException(status_code=422, detail="Idempotency-Key must not be empty")

    content_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type != "application/json":
        raise HTTPException(status_code=415, detail="Content-Type must be application/json")

    raw_body = await _read_bounded_body(request, settings.MAX_EVENT_PAYLOAD_BYTES)
    try:
        body = json.loads(raw_body, parse_constant=_reject_non_json_constant)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
        raise HTTPException(status_code=400, detail="Malformed JSON request body") from None
    try:
        payload = EventCreateRequest.model_validate(body)
    except ValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail=exc.errors(include_url=False, include_context=False),
        ) from exc

    try:
        event = ingest_event(db, current_user, endpoint_id, payload, idempotency_key)
    except EventEndpointNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Endpoint not found") from exc
    except InactiveEndpointError as exc:
        raise HTTPException(status_code=409, detail="Endpoint is inactive") from exc
    except IdempotencyConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return EventAcceptedResponse.model_validate(event)
