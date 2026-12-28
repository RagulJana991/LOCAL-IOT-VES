"""FastAPI routes for the Phase 3 Simulation Runtime API."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import EventBus
from app.core.security import SecurityManager
from app.database.session import get_db_session
from app.modules.cloud_connection.client import (
    CloudClientAuthError,
    CloudClientConnectionError,
    CloudClientResponseError,
)
from app.modules.cloud_connection.service import (
    CloudConnectionNotFoundError,
    CloudConnectionService,
)
from app.modules.hardware.templates import load_templates_from_dir
from app.modules.runtime.schemas import (
    CommandHistoryRead,
    DeviceMqttCredentialRequest,
    DeviceTelemetryInspectRead,
    FaultInjectRequest,
    LoadCloudDevicesRequest,
    LoadCloudDevicesResult,
    ModbusConfigUpdateRequest,
    ModbusProfileRead,
    RuntimeConfigUpdateRequest,
    RuntimeHealthRead,
    RuntimeInstanceRead,
    VirtualDeviceRegisterRequest,
)
from app.modules.runtime.service import (
    ModbusSyncAuthError,
    ModbusSyncConnectionError,
    ModbusSyncUpstreamError,
    RuntimeService,
    RuntimeValidationError,
)
from app.protocols.registry import ProtocolDescriptor
from app.runtime.manager import RuntimeManager, RuntimeNotFoundError
from app.simulation.hardware_models.printer_3d import PRINTER_3D_TEMPLATE_SPEC


router = APIRouter(prefix="/api/v1/runtime", tags=["simulation-runtime"])


def get_runtime_service(
    request: Request,
    session: AsyncSession = Depends(get_db_session),
) -> RuntimeService:
    """Construct RuntimeService using app-scoped dependencies."""
    security: SecurityManager = request.app.state.security_manager
    event_bus: EventBus = request.app.state.event_bus
    settings = request.app.state.settings
    runtime_manager: RuntimeManager = request.app.state.runtime_manager
    http_client_factory = getattr(request.app.state, "http_client_factory", None)
    auth_coordinator = getattr(request.app.state, "cloud_auth_coordinator", None)
    session_factory = getattr(request.app.state, "session_factory", None)
    cloud_service = CloudConnectionService(
        session=session,
        security_manager=security,
        event_bus=event_bus,
        timeout_seconds=settings.cloud_timeout_seconds,
        http_client_factory=http_client_factory,
        auth_coordinator=auth_coordinator,
        session_factory=session_factory,
    )
    return RuntimeService(
        session=session,
        security_manager=security,
        runtime_manager=runtime_manager,
        settings=settings,
        cloud_service=cloud_service,
        http_client_factory=http_client_factory,
    )


@router.get("/templates")
async def list_simulation_templates(request: Request) -> list[dict[str, Any]]:
    """List built-in simulation models (including Virtual 3D Printer) and hardware templates."""
    settings = request.app.state.settings
    file_templates = [
        t.model_dump(mode="json")
        for t in load_templates_from_dir(settings.resolve_path(settings.templates_dir))
    ]
    return [PRINTER_3D_TEMPLATE_SPEC, *file_templates]


@router.get("/southbound/protocols", response_model=list[ProtocolDescriptor])
async def list_southbound_protocols(request: Request) -> list[ProtocolDescriptor]:
    """List southbound industrial acquisition protocols and operational readiness."""
    return request.app.state.southbound_registry.list_protocols()


@router.get("/instances", response_model=list[RuntimeInstanceRead])
async def list_runtime_instances(
    service: RuntimeService = Depends(get_runtime_service),
) -> list[RuntimeInstanceRead]:
    """List all configured virtual device simulation instances."""
    return await service.list_instances()


@router.get("/instances/{device_id}", response_model=RuntimeInstanceRead)
async def get_runtime_instance(
    device_id: str,
    service: RuntimeService = Depends(get_runtime_service),
) -> RuntimeInstanceRead:
    """Fetch full runtime, sensor, and outbox summary for a virtual device."""
    try:
        return await service.get_instance(device_id)
    except RuntimeNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post("/devices", response_model=RuntimeInstanceRead, status_code=status.HTTP_201_CREATED)
async def register_virtual_device(
    payload: VirtualDeviceRegisterRequest,
    service: RuntimeService = Depends(get_runtime_service),
) -> RuntimeInstanceRead:
    """Register or update a local virtual device runtime linked to cloud resource UUIDs."""
    try:
        return await service.register_device(payload)
    except RuntimeValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc


@router.post("/cloud-connections/{connection_id}/load-devices", response_model=LoadCloudDevicesResult)
async def load_cloud_devices(
    connection_id: str,
    payload: LoadCloudDevicesRequest | None = None,
    service: RuntimeService = Depends(get_runtime_service),
) -> LoadCloudDevicesResult:
    """Load registered cloud gateways, devices, and sensors from PC1 into VES."""
    try:
        return await service.load_cloud_devices(connection_id, payload or LoadCloudDevicesRequest())
    except CloudConnectionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except CloudClientAuthError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
    except CloudClientConnectionError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    except CloudClientResponseError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc


@router.put("/devices/{device_id}/config", response_model=RuntimeInstanceRead)
async def configure_device_runtime(
    device_id: str,
    payload: RuntimeConfigUpdateRequest,
    service: RuntimeService = Depends(get_runtime_service),
) -> RuntimeInstanceRead:
    """Update persistent simulation parameters, sampling interval, or sensor profiles."""
    try:
        return await service.configure_device(device_id, payload)
    except RuntimeNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except RuntimeValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc


@router.put("/devices/{device_id}/credentials", response_model=RuntimeInstanceRead)
async def set_device_credentials(
    device_id: str,
    payload: DeviceMqttCredentialRequest,
    service: RuntimeService = Depends(get_runtime_service),
) -> RuntimeInstanceRead:
    """Securely store or rotate a virtual device's MQTT password or HTTP/WS/CoAP API key."""
    try:
        return await service.set_device_credentials(
            device_id,
            mqtt_password=payload.mqtt_password,
            device_api_key=payload.device_api_key,
        )
    except RuntimeNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except RuntimeValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc


@router.post("/devices/{device_id}/start", response_model=RuntimeInstanceRead)
async def start_device_simulation(
    device_id: str,
    request: Request,
    clear_fault: bool = Query(default=False),
    service: RuntimeService = Depends(get_runtime_service),
) -> RuntimeInstanceRead:
    """Start or resume simulation for a virtual device."""
    try:
        instance = await service.get_instance(device_id)
        await request.app.state.runtime_manager.start_device(instance.device_id, clear_fault=clear_fault)
        return await service.get_instance(instance.device_id)
    except RuntimeNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post("/devices/{device_id}/pause", response_model=RuntimeInstanceRead)
async def pause_device_simulation(
    device_id: str,
    request: Request,
    service: RuntimeService = Depends(get_runtime_service),
) -> RuntimeInstanceRead:
    """Pause telemetry sampling while keeping the MQTT command listener session alive."""
    try:
        instance = await service.get_instance(device_id)
        await request.app.state.runtime_manager.pause_device(instance.device_id)
        return await service.get_instance(instance.device_id)
    except RuntimeNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post("/devices/{device_id}/resume", response_model=RuntimeInstanceRead)
async def resume_device_simulation(
    device_id: str,
    request: Request,
    service: RuntimeService = Depends(get_runtime_service),
) -> RuntimeInstanceRead:
    """Resume a paused simulation."""
    try:
        instance = await service.get_instance(device_id)
        await request.app.state.runtime_manager.resume_device(instance.device_id)
        return await service.get_instance(instance.device_id)
    except RuntimeNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post("/devices/{device_id}/stop", response_model=RuntimeInstanceRead)
async def stop_device_simulation(
    device_id: str,
    request: Request,
    service: RuntimeService = Depends(get_runtime_service),
) -> RuntimeInstanceRead:
    """Stop simulation and disconnect MQTT gracefully."""
    try:
        instance = await service.get_instance(device_id)
        await request.app.state.runtime_manager.stop_device(instance.device_id)
        return await service.get_instance(instance.device_id)
    except RuntimeNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post("/devices/{device_id}/restart", response_model=RuntimeInstanceRead)
async def restart_device_simulation(
    device_id: str,
    request: Request,
    service: RuntimeService = Depends(get_runtime_service),
) -> RuntimeInstanceRead:
    """Restart the in-process simulation runtime from initial state."""
    try:
        instance = await service.get_instance(device_id)
        await request.app.state.runtime_manager.restart_device(instance.device_id)
        return await service.get_instance(instance.device_id)
    except RuntimeNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post("/devices/{device_id}/fault", response_model=RuntimeInstanceRead)
async def inject_device_fault(
    device_id: str,
    payload: FaultInjectRequest,
    request: Request,
    service: RuntimeService = Depends(get_runtime_service),
) -> RuntimeInstanceRead:
    """Inject or clear a virtual sensor/hardware fault."""
    try:
        instance = await service.get_instance(device_id)
        await request.app.state.runtime_manager.inject_fault(
            instance.device_id,
            fault_type=payload.fault_type,
            sensor_code=payload.sensor_code,
            override_value=payload.override_value,
            message=payload.message,
            duration_sec=payload.duration_sec,
            active=payload.active,
        )
        return await service.get_instance(instance.device_id)
    except RuntimeNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("/devices/{device_id}/health", response_model=RuntimeHealthRead)
async def get_device_runtime_health(
    device_id: str,
    service: RuntimeService = Depends(get_runtime_service),
) -> RuntimeHealthRead:
    """Read independent runtime health, MQTT connection status, and outbox metrics."""
    try:
        return await service.get_health(device_id)
    except RuntimeNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("/devices/{device_id}/telemetry", response_model=DeviceTelemetryInspectRead)
async def inspect_device_telemetry(
    device_id: str,
    limit: int = Query(default=50, ge=1, le=500),
    service: RuntimeService = Depends(get_runtime_service),
) -> DeviceTelemetryInspectRead:
    """Inspect latest generated sensor values and pending/buffered outbox messages."""
    try:
        return await service.inspect_telemetry(device_id, limit=limit)
    except RuntimeNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("/devices/{device_id}/commands", response_model=list[CommandHistoryRead])
async def inspect_device_commands(
    device_id: str,
    limit: int = Query(default=50, ge=1, le=200),
    service: RuntimeService = Depends(get_runtime_service),
) -> list[CommandHistoryRead]:
    """Inspect persisted cloud-to-device command history and deduplication records."""
    try:
        return await service.list_command_history(device_id, limit=limit)
    except RuntimeNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("/devices/{device_id}/modbus", response_model=ModbusProfileRead)
async def get_device_modbus_profile(
    device_id: str,
    service: RuntimeService = Depends(get_runtime_service),
) -> ModbusProfileRead:
    """Get persistent Modbus TCP industrial profile, machine state, and register diagnostics."""
    try:
        return await service.get_modbus_profile(device_id)
    except RuntimeNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.put("/devices/{device_id}/modbus", response_model=ModbusProfileRead)
async def configure_device_modbus_profile(
    device_id: str,
    payload: ModbusConfigUpdateRequest,
    service: RuntimeService = Depends(get_runtime_service),
) -> ModbusProfileRead:
    """Configure read-only Modbus TCP endpoint, unit ID, polling interval, and FC03/FC04 mappings."""
    try:
        return await service.configure_modbus_profile(device_id, payload)
    except RuntimeNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except RuntimeValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc


@router.post("/devices/{device_id}/modbus/poll-once", response_model=ModbusProfileRead)
async def poll_device_modbus_once(
    device_id: str,
    service: RuntimeService = Depends(get_runtime_service),
) -> ModbusProfileRead:
    """Execute an immediate read-only FC03/FC04 Modbus TCP poll and update register diagnostics."""
    try:
        return await service.poll_modbus_once(device_id)
    except RuntimeNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post("/devices/{device_id}/modbus/sync", response_model=ModbusProfileRead)
async def sync_device_modbus_profile(
    device_id: str,
    service: RuntimeService = Depends(get_runtime_service),
) -> ModbusProfileRead:
    """Synchronize Modbus TCP mappings from PC1 using the device's X-Device-Key."""
    try:
        return await service.sync_modbus_profile_from_cloud(device_id)
    except RuntimeNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ModbusSyncAuthError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
    except RuntimeValidationError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    except ModbusSyncConnectionError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    except ModbusSyncUpstreamError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
