import uuid

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database import get_db
from app.models import User
from app.schemas.endpoint import (
    EndpointCreateRequest,
    EndpointCreateResponse,
    EndpointResponse,
    EndpointSecretResponse,
    EndpointUpdateRequest,
)
from app.services.endpoint_service import (
    EndpointNotFoundError,
    create_endpoint,
    delete_endpoint,
    get_endpoint,
    list_endpoints,
    rotate_endpoint_secret,
    update_endpoint,
)

router = APIRouter(prefix="/api/v1/endpoints", tags=["Endpoints"])


@router.post(
    "",
    response_model=EndpointCreateResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_webhook_endpoint(
    payload: EndpointCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> EndpointCreateResponse:
    """Create a new webhook endpoint for the authenticated user."""
    endpoint, raw_secret = create_endpoint(db, current_user, payload)
    return EndpointCreateResponse(
        id=endpoint.id,
        user_id=endpoint.user_id,
        url=endpoint.url,
        description=endpoint.description,
        is_active=endpoint.is_active,
        created_at=endpoint.created_at,
        signing_secret=raw_secret,
    )


@router.get(
    "",
    response_model=list[EndpointResponse],
    status_code=status.HTTP_200_OK,
)
def list_webhook_endpoints(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[EndpointResponse]:
    """List all webhook endpoints belonging to the authenticated user."""
    endpoints = list_endpoints(db, current_user)
    return [EndpointResponse.model_validate(ep) for ep in endpoints]


@router.get(
    "/{endpoint_id}",
    response_model=EndpointResponse,
    status_code=status.HTTP_200_OK,
)
def get_webhook_endpoint(
    endpoint_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> EndpointResponse:
    """Retrieve a single webhook endpoint owned by the authenticated user."""
    try:
        endpoint = get_endpoint(db, current_user, endpoint_id)
    except EndpointNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    return EndpointResponse.model_validate(endpoint)


@router.patch(
    "/{endpoint_id}",
    response_model=EndpointResponse,
    status_code=status.HTTP_200_OK,
)
def update_webhook_endpoint(
    endpoint_id: uuid.UUID,
    payload: EndpointUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> EndpointResponse:
    """Update an existing webhook endpoint owned by the authenticated user."""
    try:
        endpoint = update_endpoint(db, current_user, endpoint_id, payload)
    except EndpointNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    return EndpointResponse.model_validate(endpoint)


@router.delete(
    "/{endpoint_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def delete_webhook_endpoint(
    endpoint_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    """Delete a webhook endpoint owned by the authenticated user."""
    try:
        delete_endpoint(db, current_user, endpoint_id)
    except EndpointNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/{endpoint_id}/rotate-secret",
    response_model=EndpointSecretResponse,
    status_code=status.HTTP_200_OK,
)
def rotate_webhook_endpoint_secret(
    endpoint_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> EndpointSecretResponse:
    """Generate a new signing secret for an owned endpoint."""
    try:
        endpoint, raw_secret = rotate_endpoint_secret(db, current_user, endpoint_id)
    except EndpointNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    return EndpointSecretResponse(id=endpoint.id, signing_secret=raw_secret)
