"""FastAPI routes for the Cloud Connection Manager."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import EventBus
from app.core.security import SecurityManager
from app.database.session import get_db_session
from app.modules.cloud_connection.schemas import (
    CloudAuthRequest,
    CloudAuthResult,
    CloudConnectionCreate,
    CloudConnectionRead,
    CloudConnectionUpdate,
    CloudDiscoveryResult,
    CloudTestResult,
)
from app.modules.cloud_connection.client import (
    CloudClientAuthError,
    CloudClientConnectionError,
    CloudClientResponseError,
    HttpClientFactory,
)
from app.modules.cloud_connection.service import (
    CloudConnectionConflictError,
    CloudConnectionNotFoundError,
    CloudConnectionService,
    CloudConnectionValidationError,
)


router = APIRouter(prefix="/api/v1/cloud-connections", tags=["cloud-connections"])


def get_cloud_connection_service(
    request: Request,
    session: AsyncSession = Depends(get_db_session),
) -> CloudConnectionService:
    """Construct CloudConnectionService using app-scoped dependencies."""
    security: SecurityManager = request.app.state.security_manager
    event_bus: EventBus = request.app.state.event_bus
    timeout = request.app.state.settings.cloud_timeout_seconds
    http_client_factory = getattr(request.app.state, "http_client_factory", None)
    auth_coordinator = getattr(request.app.state, "cloud_auth_coordinator", None)
    session_factory = getattr(request.app.state, "session_factory", None)
    return CloudConnectionService(
        session=session,
        security_manager=security,
        event_bus=event_bus,
        timeout_seconds=timeout,
        http_client_factory=http_client_factory,
        auth_coordinator=auth_coordinator,
        session_factory=session_factory,
    )


@router.get("/", response_model=list[CloudConnectionRead])
async def list_cloud_connections(
    service: CloudConnectionService = Depends(get_cloud_connection_service),
) -> list[CloudConnectionRead]:
    """List all configured LocalIoTCloud server connection profiles."""
    return await service.list_connections()


@router.post("/", response_model=CloudConnectionRead, status_code=status.HTTP_201_CREATED)
async def create_cloud_connection(
    payload: CloudConnectionCreate,
    service: CloudConnectionService = Depends(get_cloud_connection_service),
) -> CloudConnectionRead:
    """Register a new LocalIoTCloud server connection profile."""
    try:
        return await service.create_connection(payload)
    except CloudConnectionConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except CloudConnectionValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc


@router.get("/{connection_id}", response_model=CloudConnectionRead)
async def get_cloud_connection(
    connection_id: str,
    service: CloudConnectionService = Depends(get_cloud_connection_service),
) -> CloudConnectionRead:
    """Fetch a single cloud connection profile by ID."""
    try:
        return await service.get_connection(connection_id)
    except CloudConnectionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.patch("/{connection_id}", response_model=CloudConnectionRead)
async def update_cloud_connection(
    connection_id: str,
    payload: CloudConnectionUpdate,
    service: CloudConnectionService = Depends(get_cloud_connection_service),
) -> CloudConnectionRead:
    """Update a cloud connection profile or rotate its stored credential."""
    try:
        return await service.update_connection(connection_id, payload)
    except CloudConnectionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except CloudConnectionConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except CloudConnectionValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc


@router.delete("/{connection_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_cloud_connection(
    connection_id: str,
    service: CloudConnectionService = Depends(get_cloud_connection_service),
) -> None:
    """Delete a cloud connection profile and remove its keyring secret."""
    try:
        await service.delete_connection(connection_id)
    except CloudConnectionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post("/{connection_id}/test", response_model=CloudTestResult)
async def test_cloud_connection(
    connection_id: str,
    verify_auth: bool = Query(default=False),
    service: CloudConnectionService = Depends(get_cloud_connection_service),
) -> CloudTestResult:
    """Probe LocalIoTCloud reachability and TLS certificate verification."""
    try:
        return await service.test_connection(connection_id, verify_auth=verify_auth)
    except CloudConnectionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except CloudConnectionValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc


@router.post("/{connection_id}/authenticate", response_model=CloudAuthResult)
async def authenticate_cloud_connection(
    connection_id: str,
    payload: CloudAuthRequest,
    service: CloudConnectionService = Depends(get_cloud_connection_service),
) -> CloudAuthResult:
    """Authenticate an operator with LocalIoTCloud and store the token securely."""
    try:
        return await service.authenticate(connection_id, payload)
    except CloudConnectionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except CloudConnectionValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc


@router.get("/{connection_id}/discover", response_model=CloudDiscoveryResult)
async def discover_cloud_resources(
    connection_id: str,
    organization_id: str | None = Query(default=None),
    tenant_id: str | None = Query(default=None),
    project_id: str | None = Query(default=None),
    gateway_id: str | None = Query(default=None),
    device_id: str | None = Query(default=None),
    service: CloudConnectionService = Depends(get_cloud_connection_service),
) -> CloudDiscoveryResult:
    """Discover accessible organizations, tenants, projects, gateways, devices, and sensors."""
    try:
        return await service.discover_resources(
            connection_id=connection_id,
            organization_id=organization_id,
            tenant_id=tenant_id,
            project_id=project_id,
            gateway_id=gateway_id,
            device_id=device_id,
        )
    except CloudConnectionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except CloudConnectionValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    except CloudClientAuthError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
    except CloudClientConnectionError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    except CloudClientResponseError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
