"""Service layer for simulation runtime configuration, cloud device sync, and inspection."""

from __future__ import annotations

import math
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.config import Settings
from app.core.security import IMPLEMENTED_RUNTIME_COMMANDS, SecurityManager
from app.database.models.base import (
    ConnectionState,
    GatewayType,
    OperatingState,
    ProtocolType,
    ProvisioningState,
    RuntimeStatus,
    utc_now,
)
from app.database.models.cloud import CloudConnection, CredentialRef
from app.database.models.edge import (
    IndustrialDeviceProfile,
    ModbusRegisterMapping,
    SimulationRuntime,
    VirtualDevice,
    VirtualGateway,
    VirtualSensor,
)
from app.database.models.operations import CommandHistory, RuntimeLog
from app.modules.cloud_connection.client import (
    CloudClientAuthError,
    CloudClientConnectionError,
    CloudClientError,
    CloudClientRefreshRejectedError,
    CloudClientResponseError,
    HttpClientFactory,
    default_http_client_factory,
)
from app.modules.cloud_connection.service import (
    CloudConnectionNotFoundError,
    CloudConnectionService,
)
from app.modules.runtime.schemas import (
    CommandHistoryRead,
    DeviceTelemetryInspectRead,
    LoadCloudDevicesRequest,
    LoadCloudDevicesResult,
    ModbusConfigUpdateRequest,
    ModbusProfileRead,
    ModbusRegisterMappingRead,
    OutboxItemRead,
    OutboxSummaryRead,
    RuntimeConfigUpdateRequest,
    RuntimeHealthRead,
    RuntimeInstanceRead,
    SensorRuntimeRead,
    VirtualDeviceRegisterRequest,
)
from app.protocols.modbus.codec import DEFAULT_PRINTER_MODBUS_REGISTERS, ModbusRegisterSpec
from app.protocols.southbound import SouthboundHealth
from app.runtime.manager import RuntimeManager, RuntimeNotFoundError
from app.runtime.outbox import TelemetryOutboxStore
from app.simulation.hardware_models.printer_3d import (
    DEFAULT_PRINTER_DEVICE_ID,
    PRINTER_3D_TEMPLATE_SPEC,
    PRINTER_SENSOR_DEFAULTS,
)


class RuntimeServiceError(Exception):
    """Base error for RuntimeService."""


class RuntimeValidationError(RuntimeServiceError):
    """Raised on invalid runtime or credential parameters."""


class ModbusSyncAuthError(RuntimeServiceError):
    """Raised when device-authenticated Modbus profile sync fails authentication."""


class ModbusSyncConnectionError(RuntimeServiceError):
    """Raised when PC1 cannot be reached during Modbus profile sync."""


class ModbusSyncUpstreamError(RuntimeServiceError):
    """Raised when PC1 returns an unexpected HTTP error during Modbus profile sync."""


class RuntimeService:
    """Coordinates database state, cloud sync, credentials, and RuntimeManager."""

    def __init__(
        self,
        *,
        session: AsyncSession,
        security_manager: SecurityManager,
        runtime_manager: RuntimeManager,
        settings: Settings,
        cloud_service: CloudConnectionService,
        http_client_factory: HttpClientFactory | None = None,
    ) -> None:
        self._session = session
        self._security = security_manager
        self._manager = runtime_manager
        self._settings = settings
        self._cloud = cloud_service
        self._http_client_factory = http_client_factory
        self._outbox = TelemetryOutboxStore()

    def _has_device_secret(self, device: VirtualDevice, credential_type: str) -> bool:
        svc = self._security.build_service_name("virtual_device", credential_type)
        if self._security.retrieve_secret(svc, device.id) is not None:
            return True
        if device.cloud_device_id and self._security.retrieve_secret(svc, device.cloud_device_id) is not None:
            return True
        return False

    async def _store_device_secret(
        self,
        device: VirtualDevice,
        secret: str,
        *,
        credential_type: str,
    ) -> None:
        service, username, fingerprint = self._security.store_secret(
            entity_type="virtual_device",
            entity_id=device.id,
            credential_type=credential_type,
            secret=secret,
        )
        existing = (
            await self._session.execute(
                select(CredentialRef).where(
                    CredentialRef.entity_type == "virtual_device",
                    CredentialRef.entity_id == device.id,
                    CredentialRef.credential_type == credential_type,
                )
            )
        ).scalar_one_or_none()
        if existing is not None:
            existing.keyring_service = service
            existing.keyring_username = username
            existing.fingerprint = fingerprint
            existing.rotated_at = utc_now()
        else:
            self._session.add(
                CredentialRef(
                    entity_type="virtual_device",
                    entity_id=device.id,
                    credential_type=credential_type,
                    keyring_service=service,
                    keyring_username=username,
                    fingerprint=fingerprint,
                )
            )

    async def _get_device_full(self, device_id: str) -> VirtualDevice:
        stmt = (
            select(VirtualDevice)
            .where((VirtualDevice.id == device_id) | (VirtualDevice.cloud_device_id == device_id))
            .options(
                selectinload(VirtualDevice.sensors),
                selectinload(VirtualDevice.runtime),
                selectinload(VirtualDevice.industrial_profile).selectinload(
                    IndustrialDeviceProfile.register_mappings
                ),
                selectinload(VirtualDevice.gateway).selectinload(VirtualGateway.cloud_connection),
            )
            .execution_options(populate_existing=True)
        )
        device = (await self._session.execute(stmt)).scalar_one_or_none()
        if device is None:
            raise RuntimeNotFoundError(f"Virtual device '{device_id}' not found")
        return device

    async def _ensure_runtime_row(self, device: VirtualDevice) -> SimulationRuntime:
        rt = (
            await self._session.execute(
                select(SimulationRuntime).where(SimulationRuntime.device_id == device.id)
            )
        ).scalar_one_or_none()
        if rt is not None:
            return rt
        rt = SimulationRuntime(
            device_id=device.id,
            runtime_status=RuntimeStatus.STOPPED,
            operating_state=OperatingState.IDLE,
            simulation_profile=device.device_type or "printer_3d",
            sampling_interval_sec=device.sampling_interval_sec or self._settings.default_sampling_interval_sec,
            heartbeat_interval_sec=self._settings.default_heartbeat_interval_sec,
            outbox_max_size=self._settings.outbox_max_size,
        )
        self._session.add(rt)
        await self._session.flush()
        return rt

    @staticmethod
    def _compute_virtual_server_state(
        profile: IndustrialDeviceProfile | None,
        modbus_server_running: bool,
    ) -> str | None:
        if profile is None:
            return None
        if not profile.server_enabled:
            return "DISABLED"
        if modbus_server_running:
            return "RUNNING"
        if profile.machine_connection_state == ConnectionState.ERROR:
            return "ERROR"
        return "STOPPED"

    @staticmethod
    def _compute_modbus_acquisition_health(
        profile: IndustrialDeviceProfile | None,
    ) -> str | None:
        if profile is None:
            return None
        if profile.last_diagnostic_status == "FAILED" or (
            int(profile.error_count or 0) > 0 and int(profile.read_count or 0) == 0
        ):
            return "FAILING"
        if profile.last_diagnostic_status == "PARTIAL" or (
            int(profile.error_count or 0) > 0 and profile.last_error
        ):
            return "DEGRADED"
        if int(profile.read_count or 0) > 0 and profile.last_read_at is not None:
            return "HEALTHY"
        return "IDLE"

    @classmethod
    def _to_modbus_profile_read(
        cls,
        profile: IndustrialDeviceProfile | None,
        *,
        modbus_server_running: bool = False,
    ) -> ModbusProfileRead | None:
        if profile is None:
            return None
        return ModbusProfileRead(
            profile_id=profile.id,
            device_id=profile.device_id,
            profile_name=profile.profile_name,
            protocol=profile.protocol,
            host=profile.host,
            port=profile.port,
            unit_id=profile.unit_id,
            poll_interval_sec=profile.poll_interval_sec,
            timeout_sec=profile.timeout_sec,
            server_enabled=profile.server_enabled,
            read_only=profile.read_only,
            machine_connection_state=profile.machine_connection_state,
            modbus_server_running=modbus_server_running,
            virtual_server_state=cls._compute_virtual_server_state(profile, modbus_server_running) or "STOPPED",
            modbus_acquisition_health=cls._compute_modbus_acquisition_health(profile) or "IDLE",
            read_count=profile.read_count,
            error_count=profile.error_count,
            reconnect_count=profile.reconnect_count,
            last_latency_ms=profile.last_latency_ms,
            last_read_at=profile.last_read_at,
            last_diagnostic_read_at=profile.last_diagnostic_read_at,
            last_diagnostic_status=profile.last_diagnostic_status,
            last_synced_at=profile.last_synced_at,
            sync_status=profile.sync_status,
            last_sync_error=profile.last_sync_error,
            config_source=profile.config_source,
            last_error=profile.last_error,
            register_mappings=[
                ModbusRegisterMappingRead(
                    id=m.id,
                    sensor_code=m.sensor_code,
                    function_code=m.function_code,
                    register_address=m.register_address,
                    register_count=m.register_count,
                    data_type=m.data_type,
                    byte_order=m.byte_order,
                    word_order=m.word_order,
                    scale=m.scale,
                    offset=m.offset,
                    unit=m.unit,
                    is_enabled=m.is_enabled,
                    last_raw_registers=list(m.last_raw_registers_json or []),
                    last_decoded_value=m.last_decoded_value,
                    last_read_at=m.last_read_at,
                    last_error=m.last_error,
                )
                for m in sorted(profile.register_mappings or [], key=lambda x: x.register_address)
            ],
        )

    async def _to_instance_read(self, device: VirtualDevice) -> RuntimeInstanceRead:
        rt = await self._ensure_runtime_row(device)
        metrics = await self._outbox.get_metrics(self._session, device.id)
        proto = self._manager._resolve_device_protocol(device)
        sb_proto = self._manager._resolve_southbound_protocol(device)
        live = self._manager.get_runner_health(device.id, proto, sb_proto)
        meta = device.metadata_json or {}
        caps = meta.get("capabilities") or list(sorted(IMPLEMENTED_RUNTIME_COMMANDS))
        protocol_cfg = {
            k: meta.get(k)
            for k in ("mqtt", "http", "websocket", "coap")
            if isinstance(meta.get(k), dict)
        }
        sensors = [
            SensorRuntimeRead(
                id=s.id,
                cloud_sensor_id=s.cloud_sensor_id,
                sensor_code=s.sensor_code,
                name=s.name,
                unit=s.unit,
                generator_mode=s.generator_mode,
                generator_config=s.generator_config_json or {},
                sampling_interval_sec=s.sampling_interval_sec,
                calibration_offset=s.calibration_offset,
                calibration_scale=s.calibration_scale,
                is_enabled=s.is_enabled,
                last_value=s.last_value,
                last_sampled_at=s.last_sampled_at,
            )
            for s in sorted(device.sensors, key=lambda x: x.sensor_code)
        ]
        modbus_prof = self._to_modbus_profile_read(
            device.industrial_profile,
            modbus_server_running=bool(live.get("modbus_server_running", False)),
        )
        return RuntimeInstanceRead(
            device_id=device.id,
            cloud_device_id=device.cloud_device_id,
            gateway_id=device.gateway_id,
            cloud_gateway_id=device.gateway.cloud_gateway_id if device.gateway else None,
            cloud_connection_id=device.gateway.cloud_connection_id if device.gateway else None,
            name=device.name,
            code=device.code,
            device_type=device.device_type,
            northbound_protocol=proto,
            southbound_protocol=sb_proto,
            simulation_profile=rt.simulation_profile,
            admin_state=device.admin_state,
            connection_state=device.connection_state,
            operator_auth_state=(
                device.gateway.cloud_connection.connection_state
                if device.gateway and device.gateway.cloud_connection
                else None
            ),
            machine_connection_state=device.industrial_profile.machine_connection_state if device.industrial_profile else None,
            virtual_server_state=self._compute_virtual_server_state(
                device.industrial_profile,
                bool(live.get("modbus_server_running", False)),
            ),
            modbus_acquisition_health=self._compute_modbus_acquisition_health(
                device.industrial_profile
            ),
            provisioning_state=device.provisioning_state,
            runtime_status=rt.runtime_status,
            operating_state=rt.operating_state,
            sampling_interval_sec=rt.sampling_interval_sec,
            heartbeat_interval_sec=rt.heartbeat_interval_sec,
            seed=rt.seed,
            step_index=rt.step_index,
            has_mqtt_password=self._has_device_secret(device, "mqtt_password"),
            has_device_api_key=self._has_device_secret(device, "device_api_key"),
            adapter_implemented=bool(live["adapter_implemented"]),
            adapter_operational=bool(live["adapter_operational"]),
            readiness_message=str(live["readiness_message"]),
            southbound_implemented=bool(live.get("southbound_implemented", False)),
            southbound_operational=bool(live.get("southbound_operational", False)),
            southbound_readiness_message=str(live.get("southbound_readiness_message", "")),
            retransmission_count=int(live["retransmission_count"]),
            last_ack_state=live["last_ack_state"],
            last_stream_id=live["last_stream_id"],
            last_duplicate=bool(live["last_duplicate"]),
            downstream_persisted=bool(live["downstream_persisted"]),
            protocol_config=protocol_cfg,
            modbus_profile=modbus_prof,
            capabilities=[str(c) for c in caps],
            sensors=sensors,
            outbox=OutboxSummaryRead(
                queue_depth=metrics.queue_depth,
                dead_letter_count=metrics.dead_letter_count,
                quarantined_count=metrics.quarantined_count,
                oldest_pending_at=metrics.oldest_pending_at,
                outbox_max_size=rt.outbox_max_size,
                generated_count=rt.generated_count,
                published_count=rt.published_count,
                failed_count=rt.failed_count,
                dropped_count=rt.dropped_count,
            ),
            task_active=bool(live["task_active"]),
            mqtt_connected=bool(live["mqtt_connected"]),
            transport_connected=bool(live["transport_connected"]),
            dedicated_gateway_session=False,
            last_sample_at=rt.last_sample_at,
            last_heartbeat_at=rt.last_heartbeat_at,
            last_seen_at=device.last_seen_at,
            last_error=rt.last_error,
        )

    async def list_instances(self) -> list[RuntimeInstanceRead]:
        stmt = (
            select(VirtualDevice)
            .options(
                selectinload(VirtualDevice.sensors),
                selectinload(VirtualDevice.runtime),
                selectinload(VirtualDevice.industrial_profile).selectinload(
                    IndustrialDeviceProfile.register_mappings
                ),
                selectinload(VirtualDevice.gateway).selectinload(VirtualGateway.cloud_connection),
            )
            .order_by(VirtualDevice.created_at.asc())
        )
        devices = list((await self._session.execute(stmt)).scalars().all())
        results = [await self._to_instance_read(d) for d in devices]
        await self._session.commit()
        return results

    async def get_instance(self, device_id: str) -> RuntimeInstanceRead:
        device = await self._get_device_full(device_id)
        item = await self._to_instance_read(device)
        await self._session.commit()
        return item

    async def get_health(self, device_id: str) -> RuntimeHealthRead:
        device = await self._get_device_full(device_id)
        rt = await self._ensure_runtime_row(device)
        metrics = await self._outbox.get_metrics(self._session, device.id)
        proto = self._manager._resolve_device_protocol(device)
        sb_proto = self._manager._resolve_southbound_protocol(device)
        live = self._manager.get_runner_health(device.id, proto, sb_proto)
        await self._session.commit()
        return RuntimeHealthRead(
            device_id=device.id,
            cloud_device_id=device.cloud_device_id,
            northbound_protocol=proto,
            southbound_protocol=sb_proto,
            runtime_status=rt.runtime_status,
            operating_state=rt.operating_state,
            connection_state=device.connection_state,
            operator_auth_state=(
                device.gateway.cloud_connection.connection_state
                if device.gateway and device.gateway.cloud_connection
                else None
            ),
            machine_connection_state=device.industrial_profile.machine_connection_state if device.industrial_profile else None,
            virtual_server_state=self._compute_virtual_server_state(
                device.industrial_profile,
                bool(live.get("modbus_server_running", False)),
            ),
            modbus_acquisition_health=self._compute_modbus_acquisition_health(
                device.industrial_profile
            ),
            task_active=bool(live["task_active"]),
            mqtt_connected=bool(live["mqtt_connected"]),
            transport_connected=bool(live["transport_connected"]),
            machine_connected=bool(live.get("machine_connected", False)),
            modbus_server_running=bool(live.get("modbus_server_running", False)),
            adapter_implemented=bool(live["adapter_implemented"]),
            adapter_operational=bool(live["adapter_operational"]),
            readiness_message=str(live["readiness_message"]),
            southbound_implemented=bool(live.get("southbound_implemented", False)),
            southbound_operational=bool(live.get("southbound_operational", False)),
            southbound_readiness_message=str(live.get("southbound_readiness_message", "")),
            adapter_status=str(live["adapter_status"]),
            backoff_attempt=int(live["backoff_attempt"]),
            next_reconnect_at=live["next_reconnect_at"],
            tx_count=int(live["tx_count"]),
            rx_count=int(live["rx_count"]),
            retransmission_count=int(live["retransmission_count"]),
            last_ack_state=live["last_ack_state"],
            last_stream_id=live["last_stream_id"],
            last_duplicate=bool(live["last_duplicate"]),
            downstream_persisted=bool(live["downstream_persisted"]),
            has_mqtt_password=self._has_device_secret(device, "mqtt_password"),
            has_device_api_key=self._has_device_secret(device, "device_api_key"),
            dedicated_gateway_session=False,
            last_sample_at=rt.last_sample_at,
            last_heartbeat_at=rt.last_heartbeat_at,
            last_error=rt.last_error,
            last_adapter_error=live["last_adapter_error"],
            outbox=OutboxSummaryRead(
                queue_depth=metrics.queue_depth,
                dead_letter_count=metrics.dead_letter_count,
                quarantined_count=metrics.quarantined_count,
                oldest_pending_at=metrics.oldest_pending_at,
                outbox_max_size=rt.outbox_max_size,
                generated_count=rt.generated_count,
                published_count=rt.published_count,
                failed_count=rt.failed_count,
                dropped_count=rt.dropped_count,
            ),
        )

    async def register_device(self, payload: VirtualDeviceRegisterRequest) -> RuntimeInstanceRead:
        """Create or update a local VirtualDevice + VirtualGateway + VirtualSensors + SimulationRuntime."""
        if payload.ca_cert_path:
            try:
                self._security.validate_ca_cert_path(payload.ca_cert_path)
            except FileNotFoundError as exc:
                raise RuntimeValidationError(str(exc)) from exc

        gw_code = f"GW-{payload.cloud_gateway_id[:8]}" if payload.cloud_gateway_id else f"GW-{payload.code}"
        gw_stmt = select(VirtualGateway).where(
            (VirtualGateway.cloud_gateway_id == payload.cloud_gateway_id)
            if payload.cloud_gateway_id
            else (VirtualGateway.code == gw_code)
        )
        gateway = (await self._session.execute(gw_stmt)).scalar_one_or_none()
        if gateway is None:
            gateway = VirtualGateway(
                cloud_connection_id=payload.cloud_connection_id,
                cloud_gateway_id=payload.cloud_gateway_id,
                name=f"Gateway for {payload.name}",
                code=gw_code,
                gateway_type=GatewayType.MQTT,
                northbound_protocol=ProtocolType.MQTT,
                southbound_protocols_json=["MQTT"],
                provisioning_state=(
                    ProvisioningState.PROVISIONED
                    if payload.cloud_gateway_id
                    else ProvisioningState.UNPROVISIONED
                ),
            )
            self._session.add(gateway)
            await self._session.flush()

        existing_stmt = select(VirtualDevice).where(
            (VirtualDevice.cloud_device_id == payload.cloud_device_id)
            if payload.cloud_device_id
            else (VirtualDevice.code == payload.code)
        ).options(selectinload(VirtualDevice.sensors), selectinload(VirtualDevice.runtime))
        device = (await self._session.execute(existing_stmt)).scalar_one_or_none()

        caps = [c.upper() for c in (payload.capabilities or sorted(IMPLEMENTED_RUNTIME_COMMANDS))]
        mqtt_cfg: dict[str, Any] = {
            "broker_port": payload.mqtt_broker_port,
            "verify_tls": payload.verify_tls,
        }
        if payload.mqtt_broker_host:
            mqtt_cfg["broker_host"] = payload.mqtt_broker_host
        if payload.ca_cert_path:
            mqtt_cfg["ca_cert_path"] = payload.ca_cert_path

        http_cfg: dict[str, Any] = {"verify_tls": payload.verify_tls}
        if payload.http_base_url:
            http_cfg["base_url"] = payload.http_base_url
        if payload.ca_cert_path:
            http_cfg["ca_cert_path"] = payload.ca_cert_path

        ws_cfg: dict[str, Any] = {
            "verify_tls": payload.verify_tls,
            "ws_auth_mode": payload.ws_auth_mode,
        }
        if payload.ws_url:
            ws_cfg["ws_url"] = payload.ws_url
        if payload.ws_path:
            ws_cfg["ws_path"] = payload.ws_path
        if payload.http_base_url:
            ws_cfg["base_url"] = payload.http_base_url
        if payload.ca_cert_path:
            ws_cfg["ca_cert_path"] = payload.ca_cert_path

        coap_cfg: dict[str, Any] = {
            "coap_auth_mode": payload.coap_auth_mode,
            "verify_tls": payload.verify_tls,
        }
        if payload.coap_base_url or payload.http_base_url:
            coap_cfg["base_url"] = payload.coap_base_url or payload.http_base_url
        if payload.coap_host:
            coap_cfg["coap_host"] = payload.coap_host
        if payload.coap_port is not None:
            coap_cfg["coap_port"] = payload.coap_port
        if payload.coap_path:
            coap_cfg["coap_path"] = payload.coap_path
        if payload.ca_cert_path:
            coap_cfg["ca_cert_path"] = payload.ca_cert_path

        effective_source_proto = payload.southbound_protocol or payload.northbound_protocol

        if device is None:
            dev_id = payload.cloud_device_id or None
            device = VirtualDevice(
                id=dev_id,
                gateway_id=gateway.id,
                cloud_device_id=payload.cloud_device_id,
                name=payload.name,
                code=payload.code,
                device_type=payload.device_type,
                source_protocol=effective_source_proto,
                provisioning_state=(
                    ProvisioningState.PROVISIONED
                    if payload.cloud_device_id
                    else ProvisioningState.UNPROVISIONED
                ),
                sampling_interval_sec=payload.sampling_interval_sec,
                metadata_json={
                    "capabilities": caps,
                    "northbound_protocol": payload.northbound_protocol.value,
                    "mqtt": mqtt_cfg,
                    "http": http_cfg,
                    "websocket": ws_cfg,
                    "coap": coap_cfg,
                },
            )
            self._session.add(device)
            await self._session.flush()
        else:
            device.name = payload.name
            device.device_type = payload.device_type
            device.source_protocol = effective_source_proto
            device.sampling_interval_sec = payload.sampling_interval_sec
            meta = dict(device.metadata_json or {})
            meta["capabilities"] = caps
            meta["northbound_protocol"] = payload.northbound_protocol.value
            meta["mqtt"] = {**dict(meta.get("mqtt") or {}), **mqtt_cfg}
            meta["http"] = {**dict(meta.get("http") or {}), **http_cfg}
            meta["websocket"] = {**dict(meta.get("websocket") or {}), **ws_cfg}
            meta["coap"] = {**dict(meta.get("coap") or {}), **coap_cfg}
            device.metadata_json = meta

        sensor_specs = payload.sensors
        if sensor_specs is None and payload.simulation_profile == "printer_3d":
            sensor_specs = PRINTER_3D_TEMPLATE_SPEC["sensors"]

        if sensor_specs:
            existing_sensor_rows = list(
                (
                    await self._session.execute(
                        select(VirtualSensor).where(VirtualSensor.device_id == device.id)
                    )
                )
                .scalars()
                .all()
            )
            existing_sensors = {s.sensor_code.upper(): s for s in existing_sensor_rows}
            for spec in sensor_specs:
                code = str(spec["sensor_code"]).upper()
                if code in existing_sensors:
                    continue
                self._session.add(
                    VirtualSensor(
                        device_id=device.id,
                        cloud_sensor_id=spec.get("cloud_sensor_id"),
                        sensor_code=code,
                        name=str(spec.get("name") or code),
                        unit=str(spec.get("unit") or ""),
                        source_protocol=ProtocolType.MQTT,
                        generator_mode=str(spec.get("generator_mode") or payload.simulation_profile),
                        generator_config_json=dict(spec.get("generator_config") or PRINTER_SENSOR_DEFAULTS.get(code, {})),
                        sampling_interval_sec=float(spec.get("sampling_interval_sec") or payload.sampling_interval_sec),
                    )
                )

        rt = await self._ensure_runtime_row(device)
        rt.simulation_profile = payload.simulation_profile
        rt.sampling_interval_sec = payload.sampling_interval_sec
        rt.heartbeat_interval_sec = payload.heartbeat_interval_sec
        rt.seed = payload.seed
        rt.outbox_max_size = payload.outbox_max_size

        if payload.mqtt_password:
            await self._store_device_secret(device, payload.mqtt_password, credential_type="mqtt_password")
        if payload.device_api_key:
            await self._store_device_secret(device, payload.device_api_key, credential_type="device_api_key")

        if payload.southbound_protocol == ProtocolType.MODBUS:
            await self._ensure_modbus_profile(
                device,
                host=payload.modbus_host,
                port=payload.modbus_port,
                unit_id=payload.modbus_unit_id,
                poll_interval_sec=payload.sampling_interval_sec,
                server_enabled=payload.modbus_server_enabled,
                register_inputs=payload.modbus_registers,
            )

        await self._session.commit()
        refreshed = await self._get_device_full(device.id)
        item = await self._to_instance_read(refreshed)
        await self._session.commit()
        return item

    async def configure_device(
        self,
        device_id: str,
        payload: RuntimeConfigUpdateRequest,
    ) -> RuntimeInstanceRead:
        device = await self._get_device_full(device_id)
        rt = await self._ensure_runtime_row(device)

        if payload.ca_cert_path:
            try:
                self._security.validate_ca_cert_path(payload.ca_cert_path)
            except FileNotFoundError as exc:
                raise RuntimeValidationError(str(exc)) from exc

        if payload.simulation_profile is not None:
            rt.simulation_profile = payload.simulation_profile
        if payload.sampling_interval_sec is not None:
            rt.sampling_interval_sec = payload.sampling_interval_sec
            device.sampling_interval_sec = payload.sampling_interval_sec
            for sensor in device.sensors:
                sensor.sampling_interval_sec = payload.sampling_interval_sec
        if payload.heartbeat_interval_sec is not None:
            rt.heartbeat_interval_sec = payload.heartbeat_interval_sec
        if "seed" in payload.model_fields_set:
            rt.seed = payload.seed
        if payload.outbox_max_size is not None:
            rt.outbox_max_size = payload.outbox_max_size
        if payload.operating_state is not None:
            rt.operating_state = payload.operating_state
            state_json = dict(rt.sensor_state_json or {})
            state_json["operating_state"] = payload.operating_state.value
            rt.sensor_state_json = state_json

        cfg = dict(rt.config_json or {})
        if payload.auto_cycle is not None:
            cfg["auto_cycle"] = payload.auto_cycle
        if payload.include_event_id is not None:
            cfg["include_event_id"] = payload.include_event_id
        if payload.verify_downstream is not None:
            cfg["verify_downstream"] = payload.verify_downstream
        rt.config_json = cfg

        meta = dict(device.metadata_json or {})
        protocol_changed = False
        if payload.northbound_protocol is not None:
            protocol_changed = meta.get("northbound_protocol") != payload.northbound_protocol.value
            meta["northbound_protocol"] = payload.northbound_protocol.value
            if device.source_protocol != ProtocolType.MODBUS:
                device.source_protocol = payload.northbound_protocol
        if payload.capabilities is not None:
            meta["capabilities"] = [c.upper() for c in payload.capabilities]

        mqtt_cfg = dict(meta.get("mqtt") or {})
        if payload.mqtt_broker_host is not None:
            mqtt_cfg["broker_host"] = payload.mqtt_broker_host
        if payload.mqtt_broker_port is not None:
            mqtt_cfg["broker_port"] = payload.mqtt_broker_port

        http_cfg = dict(meta.get("http") or {})
        if payload.http_base_url is not None:
            http_cfg["base_url"] = payload.http_base_url

        ws_cfg = dict(meta.get("websocket") or {})
        if payload.ws_url is not None:
            ws_cfg["ws_url"] = payload.ws_url
        if payload.ws_path is not None:
            ws_cfg["ws_path"] = payload.ws_path
        if payload.ws_auth_mode is not None:
            ws_cfg["ws_auth_mode"] = payload.ws_auth_mode
        if payload.http_base_url is not None:
            ws_cfg["base_url"] = payload.http_base_url

        coap_cfg = dict(meta.get("coap") or {})
        if payload.coap_auth_mode is not None:
            coap_cfg["coap_auth_mode"] = payload.coap_auth_mode
        if payload.coap_base_url is not None:
            coap_cfg["base_url"] = payload.coap_base_url
        elif payload.http_base_url is not None:
            coap_cfg["base_url"] = payload.http_base_url
        if payload.coap_host is not None:
            coap_cfg["coap_host"] = payload.coap_host
        if payload.coap_port is not None:
            coap_cfg["coap_port"] = payload.coap_port
        if payload.coap_path is not None:
            coap_cfg["coap_path"] = payload.coap_path

        for sub_cfg in (mqtt_cfg, http_cfg, ws_cfg, coap_cfg):
            if payload.ca_cert_path is not None:
                sub_cfg["ca_cert_path"] = payload.ca_cert_path
            if payload.verify_tls is not None:
                sub_cfg["verify_tls"] = payload.verify_tls

        meta["mqtt"] = mqtt_cfg
        meta["http"] = http_cfg
        meta["websocket"] = ws_cfg
        meta["coap"] = coap_cfg
        device.metadata_json = meta

        await self._session.commit()

        if payload.sensor_profiles:
            await self._manager.configure_sensor_profiles(device.id, payload.sensor_profiles)

        if protocol_changed or any(
            v is not None
            for v in (
                payload.mqtt_broker_host,
                payload.mqtt_broker_port,
                payload.http_base_url,
                payload.ws_url,
                payload.ws_path,
                payload.ws_auth_mode,
                payload.coap_auth_mode,
                payload.coap_base_url,
                payload.coap_host,
                payload.coap_port,
                payload.coap_path,
                payload.ca_cert_path,
                payload.verify_tls,
            )
        ):
            await self._manager.reset_adapter_on_protocol_change(device.id)
        else:
            self._manager.wake_device(device.id)
        refreshed = await self._get_device_full(device.id)
        item = await self._to_instance_read(refreshed)
        await self._session.commit()
        return item

    async def set_device_credentials(
        self,
        device_id: str,
        *,
        mqtt_password: str | None = None,
        device_api_key: str | None = None,
    ) -> RuntimeInstanceRead:
        if not mqtt_password and not device_api_key:
            raise RuntimeValidationError("Provide mqtt_password and/or device_api_key")
        device = await self._get_device_full(device_id)
        if mqtt_password:
            await self._store_device_secret(device, mqtt_password, credential_type="mqtt_password")
        if device_api_key:
            await self._store_device_secret(device, device_api_key, credential_type="device_api_key")
        await self._session.commit()
        await self._manager.reset_adapter_on_protocol_change(device.id)
        refreshed = await self._get_device_full(device.id)
        item = await self._to_instance_read(refreshed)
        await self._session.commit()
        return item

    async def load_cloud_devices(
        self,
        connection_id: str,
        payload: LoadCloudDevicesRequest,
    ) -> LoadCloudDevicesResult:
        """Load registered gateways, devices, and sensors from PC1 into VES."""
        conn: CloudConnection = await self._cloud.get_connection_model(connection_id)
        client = await self._cloud.build_managed_client(conn)

        if (
            conn.auth_mode != "api_key"
            and not client.access_token
            and not client.refresh_token
        ):
            reason = "Authentication required: no active session tokens stored"
            await self._cloud.handle_refresh_rejected(conn.id, reason)
            if self._cloud._session_factory is not None:
                await self._session.refresh(conn)
            raise CloudClientRefreshRejectedError(reason)

        warnings: list[str] = []
        fetched_gateways: list[dict[str, Any]] = []
        fetched_devices_by_gw: dict[str, list[dict[str, Any]]] = {}
        fetched_sensors_by_dev: dict[str, list[dict[str, Any]]] = {}
        fetched_caps_by_dev: dict[str, list[str]] = {}

        try:
            async with client:
                target_project_id = payload.project_id or conn.project_id
                if target_project_id:
                    fetched_gateways = await client.list_gateways(target_project_id)
                elif payload.device_id and not payload.gateway_id:
                    dev_detail = await client.get_device(payload.device_id)
                    if dev_detail:
                        gw_id = str(dev_detail.get("gateway_id") or "cloud-gateway")
                        fetched_gateways = [
                            {
                                "id": gw_id,
                                "code": f"GW-{gw_id[:8]}",
                                "name": f"Cloud Gateway {gw_id[:8]}",
                                "protocol": dev_detail.get("connectivity_protocol") or "MQTT",
                            }
                        ]
                        fetched_devices_by_gw[gw_id] = [dev_detail]
                elif payload.gateway_id:
                    fetched_gateways = [
                        {
                            "id": payload.gateway_id,
                            "code": f"GW-{payload.gateway_id[:8]}",
                            "name": f"Cloud Gateway {payload.gateway_id[:8]}",
                            "protocol": "MQTT",
                        }
                    ]
                else:
                    # Auto-discover across accessible devices or org->tenant->project->gateway hierarchy
                    used_all_devices = False
                    try:
                        all_devs = await client.list_all_devices()
                        used_all_devices = True
                        for dev in all_devs:
                            gw_id = str(dev.get("gateway_id") or "cloud-gateway")
                            if gw_id not in fetched_devices_by_gw:
                                fetched_devices_by_gw[gw_id] = []
                                fetched_gateways.append(
                                    {
                                        "id": gw_id,
                                        "code": f"GW-{gw_id[:8]}",
                                        "name": f"Cloud Gateway {gw_id[:8]}",
                                        "protocol": dev.get("connectivity_protocol") or "MQTT",
                                    }
                                )
                            fetched_devices_by_gw[gw_id].append(dev)
                    except CloudClientResponseError as exc:
                        if exc.status_code != 404:
                            raise

                    if not used_all_devices:
                        orgs = await client.list_organizations()
                        for org in orgs:
                            org_id = str(org.get("id") or "")
                            if not org_id:
                                continue
                            tenants = await client.list_tenants(org_id)
                            for ten in tenants:
                                ten_id = str(ten.get("id") or "")
                                if not ten_id:
                                    continue
                                projects = await client.list_projects(ten_id)
                                for proj in projects:
                                    proj_id = str(proj.get("id") or "")
                                    if proj_id:
                                        fetched_gateways.extend(
                                            await client.list_gateways(proj_id)
                                        )

                if payload.gateway_id and not any(
                    str(g.get("id")) == payload.gateway_id for g in fetched_gateways
                ):
                    fetched_gateways.append(
                        {
                            "id": payload.gateway_id,
                            "code": f"GW-{payload.gateway_id[:8]}",
                            "name": f"Cloud Gateway {payload.gateway_id[:8]}",
                            "protocol": "MQTT",
                        }
                    )

                for cg in fetched_gateways:
                    cg_id = str(cg.get("id") or "")
                    if not cg_id:
                        continue
                    if payload.gateway_id and cg_id != payload.gateway_id:
                        continue

                    if cg_id in fetched_devices_by_gw:
                        cloud_devices = fetched_devices_by_gw[cg_id]
                    else:
                        try:
                            cloud_devices = await client.list_devices(cg_id)
                        except CloudClientResponseError as exc:
                            if payload.device_id:
                                dev_detail = await client.get_device(payload.device_id)
                                cloud_devices = [dev_detail] if dev_detail else []
                            else:
                                raise exc
                        fetched_devices_by_gw[cg_id] = cloud_devices

                    for cd in cloud_devices:
                        cd_id = str(cd.get("id") or "")
                        if not cd_id:
                            continue
                        if payload.device_id and cd_id != payload.device_id:
                            continue

                        try:
                            cloud_sensors = await client.list_sensors(cd_id)
                        except CloudClientResponseError as exc:
                            warnings.append(f"sensors({cd_id}): {exc}")
                            cloud_sensors = []
                        fetched_sensors_by_dev[cd_id] = cloud_sensors

                        caps = list(sorted(IMPLEMENTED_RUNTIME_COMMANDS))
                        try:
                            cap_resp = await client.get_device_capabilities(cd_id)
                            remote_caps = [
                                str(item.get("capability_key", "")).upper()
                                for item in cap_resp.get("capabilities", [])
                                if item.get("supported", True) and item.get("capability_key")
                            ]
                            if remote_caps:
                                caps = remote_caps
                        except CloudClientResponseError:
                            pass

                        if payload.sync_capabilities:
                            try:
                                await client.update_device_capabilities(
                                    cd_id,
                                    [
                                        {
                                            "capability_key": key,
                                            "display_name": key.replace("_", " ").title(),
                                            "category": "command",
                                            "supported": True,
                                            "source": "ves_runtime",
                                        }
                                        for key in sorted(IMPLEMENTED_RUNTIME_COMMANDS)
                                    ],
                                )
                                caps = sorted(IMPLEMENTED_RUNTIME_COMMANDS)
                            except CloudClientResponseError as exc:
                                warnings.append(f"sync_capabilities({cd_id}): {exc}")
                        fetched_caps_by_dev[cd_id] = caps
        except CloudClientRefreshRejectedError as exc:
            if self._cloud._session_factory is not None:
                await self._session.refresh(conn)
            else:
                conn.connection_state = ConnectionState.AUTH_REQUIRED
                conn.last_error = str(exc)
                await self._session.commit()
            raise
        except CloudClientAuthError as exc:
            cached = self._cloud._auth_coordinator.get_cached(conn.id)
            if cached is not None and cached.auth_required:
                if self._cloud._session_factory is not None:
                    await self._session.refresh(conn)
                raise CloudClientRefreshRejectedError(str(exc)) from exc
            conn.connection_state = ConnectionState.AUTH_FAILED
            conn.last_error = str(exc)
            await self._session.commit()
            raise
        except CloudClientConnectionError as exc:
            conn.connection_state = ConnectionState.UNREACHABLE
            conn.last_error = str(exc)
            await self._session.commit()
            raise
        except CloudClientResponseError as exc:
            conn.connection_state = ConnectionState.ERROR
            conn.last_error = str(exc)
            await self._session.commit()
            raise

        gateways_loaded = 0
        devices_loaded = 0
        sensors_loaded = 0
        loaded_device_ids: list[str] = []

        async with self._cloud._auth_coordinator.get_import_lock(conn.id):
            if self._cloud._session_factory is not None:
                await self._session.refresh(conn)
            conn.connection_state = ConnectionState.CONNECTED
            conn.last_connected_at = utc_now()
            conn.last_error = None

            for cg in fetched_gateways:
                cg_id = str(cg.get("id") or "")
                if not cg_id:
                    continue
                if payload.gateway_id and cg_id != payload.gateway_id:
                    continue

                local_gw = (
                    await self._session.execute(
                        select(VirtualGateway)
                        .where(VirtualGateway.cloud_gateway_id == cg_id)
                        .execution_options(populate_existing=True)
                    )
                ).scalar_one_or_none()
                if local_gw is None:
                    local_gw = VirtualGateway(
                        cloud_connection_id=conn.id,
                        cloud_gateway_id=cg_id,
                        name=str(cg.get("name") or f"Cloud Gateway {cg_id[:8]}"),
                        code=str(cg.get("code") or f"GW-{cg_id[:8]}"),
                        gateway_type=GatewayType.MQTT,
                        northbound_protocol=ProtocolType.MQTT,
                        southbound_protocols_json=[str(cg.get("protocol") or "MQTT")],
                        provisioning_state=ProvisioningState.PROVISIONED,
                    )
                    self._session.add(local_gw)
                    await self._session.flush()
                else:
                    local_gw.cloud_connection_id = conn.id
                    local_gw.name = str(cg.get("name") or local_gw.name)
                gateways_loaded += 1

                for cd in fetched_devices_by_gw.get(cg_id, []):
                    cd_id = str(cd.get("id") or "")
                    if not cd_id:
                        continue
                    if payload.device_id and cd_id != payload.device_id:
                        continue

                    cloud_sensors = fetched_sensors_by_dev.get(cd_id, [])
                    sensor_codes = {str(s.get("code") or "").upper() for s in cloud_sensors}
                    inferred_profile = payload.simulation_profile
                    if not inferred_profile:
                        if cd_id == DEFAULT_PRINTER_DEVICE_ID or {
                            "NOZZLE_TEMP",
                            "BED_TEMP",
                            "POWER",
                            "PRINT_PROGRESS",
                        }.issubset(sensor_codes):
                            inferred_profile = "printer_3d"
                        else:
                            inferred_profile = str(cd.get("device_type") or "printer_3d")

                    caps = fetched_caps_by_dev.get(cd_id) or list(sorted(IMPLEMENTED_RUNTIME_COMMANDS))
                    local_dev = (
                        await self._session.execute(
                            select(VirtualDevice)
                            .where(
                                (VirtualDevice.cloud_device_id == cd_id) | (VirtualDevice.id == cd_id)
                            )
                            .options(selectinload(VirtualDevice.sensors), selectinload(VirtualDevice.runtime))
                            .execution_options(populate_existing=True)
                        )
                    ).scalar_one_or_none()

                    if local_dev is None:
                        local_dev = VirtualDevice(
                            id=cd_id,
                            gateway_id=local_gw.id,
                            cloud_device_id=cd_id,
                            name=str(cd.get("name") or f"Device {cd_id[:8]}"),
                            code=str(cd.get("code") or f"DEV-{cd_id[:8]}"),
                            device_type=str(cd.get("device_type") or inferred_profile),
                            source_protocol=ProtocolType.MQTT,
                            provisioning_state=ProvisioningState.PROVISIONED,
                            sampling_interval_sec=self._settings.default_sampling_interval_sec,
                            metadata_json={"capabilities": caps},
                        )
                        self._session.add(local_dev)
                        await self._session.flush()
                        is_new_runtime = True
                    else:
                        local_dev.gateway_id = local_gw.id
                        local_dev.cloud_device_id = cd_id
                        local_dev.name = str(cd.get("name") or local_dev.name)
                        meta = dict(local_dev.metadata_json or {})
                        meta["capabilities"] = caps
                        local_dev.metadata_json = meta
                        is_new_runtime = local_dev.runtime is None
                    devices_loaded += 1

                    rt = await self._ensure_runtime_row(local_dev)
                    if payload.simulation_profile or is_new_runtime or not rt.simulation_profile:
                        rt.simulation_profile = inferred_profile

                    existing_sensor_rows = list(
                        (
                            await self._session.execute(
                                select(VirtualSensor).where(VirtualSensor.device_id == local_dev.id)
                            )
                        )
                        .scalars()
                        .all()
                    )
                    existing_sensors = {s.sensor_code.upper(): s for s in existing_sensor_rows}
                    for cs in cloud_sensors:
                        cs_code = str(cs.get("code") or "").upper()
                        if not cs_code:
                            continue
                        cs_id = str(cs.get("id") or "") or None
                        default_cfg = PRINTER_SENSOR_DEFAULTS.get(cs_code, {})
                        if cs_code in existing_sensors:
                            vs = existing_sensors[cs_code]
                            vs.cloud_sensor_id = cs_id
                            vs.name = str(cs.get("name") or vs.name)
                            if cs.get("unit"):
                                vs.unit = str(cs["unit"])
                        else:
                            self._session.add(
                                VirtualSensor(
                                    device_id=local_dev.id,
                                    cloud_sensor_id=cs_id,
                                    sensor_code=cs_code,
                                    name=str(cs.get("name") or cs_code),
                                    unit=str(cs.get("unit") or default_cfg.get("unit") or ""),
                                    source_protocol=ProtocolType.MQTT,
                                    generator_mode=inferred_profile,
                                    generator_config_json=dict(default_cfg),
                                    sampling_interval_sec=float(
                                        cs.get("sampling_interval") or rt.sampling_interval_sec
                                    ),
                                    calibration_offset=float(cs.get("calibration_offset") or 0.0),
                                    calibration_scale=float(cs.get("calibration_scale") or 1.0),
                                )
                            )
                        sensors_loaded += 1

                    loaded_device_ids.append(local_dev.id)

            await self._session.commit()
        instances: list[RuntimeInstanceRead] = []
        for dev_id in loaded_device_ids:
            dev = await self._get_device_full(dev_id)
            instances.append(await self._to_instance_read(dev))
        await self._session.commit()

        if warnings:
            load_status = "partial"
            message = (
                f"Loaded {devices_loaded} device(s) and {sensors_loaded} sensor(s) with warnings."
            )
        elif devices_loaded == 0:
            load_status = "empty"
            message = "Discovery succeeded: 0 devices found on LocalIoTCloud."
        else:
            load_status = "success"
            message = f"Loaded {devices_loaded} device(s) and {sensors_loaded} sensor(s) from LocalIoTCloud."

        return LoadCloudDevicesResult(
            cloud_connection_id=conn.id,
            status=load_status,
            message=message,
            auth_required=False,
            gateways_loaded=gateways_loaded,
            devices_loaded=devices_loaded,
            sensors_loaded=sensors_loaded,
            instances=instances,
            warnings=warnings,
        )

    async def inspect_telemetry(self, device_id: str, limit: int = 50) -> DeviceTelemetryInspectRead:
        device = await self._get_device_full(device_id)
        rt = await self._ensure_runtime_row(device)
        metrics = await self._outbox.get_metrics(self._session, device.id)
        pending = await self._outbox.list_pending(self._session, device.id, limit=limit)
        sensors = [
            SensorRuntimeRead(
                id=s.id,
                cloud_sensor_id=s.cloud_sensor_id,
                sensor_code=s.sensor_code,
                name=s.name,
                unit=s.unit,
                generator_mode=s.generator_mode,
                generator_config=s.generator_config_json or {},
                sampling_interval_sec=s.sampling_interval_sec,
                calibration_offset=s.calibration_offset,
                calibration_scale=s.calibration_scale,
                is_enabled=s.is_enabled,
                last_value=s.last_value,
                last_sampled_at=s.last_sampled_at,
            )
            for s in sorted(device.sensors, key=lambda x: x.sensor_code)
        ]
        await self._session.commit()
        return DeviceTelemetryInspectRead(
            device_id=device.id,
            cloud_device_id=device.cloud_device_id,
            runtime_status=rt.runtime_status,
            operating_state=rt.operating_state,
            connection_state=device.connection_state,
            sensors=sensors,
            outbox=OutboxSummaryRead(
                queue_depth=metrics.queue_depth,
                dead_letter_count=metrics.dead_letter_count,
                quarantined_count=metrics.quarantined_count,
                oldest_pending_at=metrics.oldest_pending_at,
                outbox_max_size=rt.outbox_max_size,
                generated_count=rt.generated_count,
                published_count=rt.published_count,
                failed_count=rt.failed_count,
                dropped_count=rt.dropped_count,
            ),
            pending_messages=[
                OutboxItemRead(
                    id=row.id,
                    event_id=row.event_id,
                    sensor_code=row.sensor_code,
                    value=row.value,
                    unit=row.unit,
                    sampled_at=row.sampled_at,
                    sequence=row.sequence,
                    delivery_state=row.delivery_state,
                    retry_count=row.retry_count,
                    max_retries=row.max_retries,
                    dead_letter=row.dead_letter,
                    quarantined=row.quarantined,
                    quarantine_reason=row.quarantine_reason,
                    quarantined_at=row.quarantined_at,
                    acquisition_source=row.acquisition_source,
                    acquisition_protocol=row.acquisition_protocol,
                    next_retry_at=row.next_retry_at,
                    last_error=row.last_error,
                    payload_json=row.payload_json or {},
                )
                for row in pending
            ],
        )

    async def list_command_history(self, device_id: str, limit: int = 50) -> list[CommandHistoryRead]:
        device = await self._get_device_full(device_id)
        stmt = (
            select(CommandHistory)
            .where(CommandHistory.device_id == device.id)
            .order_by(CommandHistory.created_at.desc())
            .limit(limit)
        )
        rows = list((await self._session.execute(stmt)).scalars().all())
        return [
            CommandHistoryRead(
                id=row.id,
                command_id=row.command_id,
                device_id=row.device_id,
                command_name=row.command_name,
                status=row.status,
                payload_json=row.payload_json or {},
                response_json=row.response_json or {},
                issued_at=row.issued_at,
                expires_at=row.expires_at,
                executed_at=row.executed_at,
                error_message=row.error_message,
                created_at=row.created_at,
            )
            for row in rows
        ]

    async def _ensure_modbus_profile(
        self,
        device: VirtualDevice,
        *,
        host: str = "127.0.0.1",
        port: int = 1502,
        unit_id: int = 1,
        poll_interval_sec: float = 5.0,
        timeout_sec: float = 3.0,
        server_enabled: bool = True,
        register_inputs: list[Any] | None = None,
        config_json_patch: dict[str, Any] | None = None,
        sensor_id_hints: dict[str, str] | None = None,
        preserve_unchanged_diagnostics: bool = False,
    ) -> IndustrialDeviceProfile:
        profile = (
            await self._session.execute(
                select(IndustrialDeviceProfile)
                .where(IndustrialDeviceProfile.device_id == device.id)
                .options(selectinload(IndustrialDeviceProfile.register_mappings))
            )
        ).scalar_one_or_none()
        if profile is None:
            profile = IndustrialDeviceProfile(
                device_id=device.id,
                profile_name=f"{device.name} Modbus TCP",
                protocol=ProtocolType.MODBUS,
                host=host,
                port=port,
                unit_id=unit_id,
                poll_interval_sec=poll_interval_sec,
                timeout_sec=timeout_sec,
                server_enabled=server_enabled,
                read_only=True,
                config_json=dict(config_json_patch or {}),
            )
            self._session.add(profile)
            await self._session.flush()
        else:
            profile.host = host
            profile.port = port
            profile.unit_id = unit_id
            profile.poll_interval_sec = poll_interval_sec
            profile.timeout_sec = timeout_sec
            profile.server_enabled = server_enabled
            profile.read_only = True
            if config_json_patch is not None:
                merged_cfg = dict(profile.config_json or {})
                merged_cfg.update(config_json_patch)
                profile.config_json = merged_cfg

        existing_maps = list(
            (
                await self._session.execute(
                    select(ModbusRegisterMapping).where(ModbusRegisterMapping.profile_id == profile.id)
                )
            )
            .scalars()
            .all()
        )
        if register_inputs is not None or not existing_maps:
            sensor_rows = list(
                (
                    await self._session.execute(
                        select(VirtualSensor).where(VirtualSensor.device_id == device.id)
                    )
                )
                .scalars()
                .all()
            )
            sensor_by_code = {s.sensor_code.upper(): s for s in sensor_rows}
            sensor_by_cloud_id = {
                s.cloud_sensor_id: s for s in sensor_rows if s.cloud_sensor_id
            }
            specs = (
                [ModbusRegisterSpec.model_validate(item.model_dump()) for item in register_inputs]
                if register_inputs is not None
                else [spec.model_copy() for spec in DEFAULT_PRINTER_MODBUS_REGISTERS]
            )
            hints = sensor_id_hints or {}

            if preserve_unchanged_diagnostics and existing_maps:
                existing_by_code = {m.sensor_code.upper(): m for m in existing_maps}
                keep_codes: set[str] = set()
                for spec in specs:
                    code = spec.sensor_code.upper()
                    keep_codes.add(code)
                    hint_id = hints.get(code)
                    sensor = (
                        sensor_by_cloud_id.get(hint_id)
                        if hint_id
                        else None
                    ) or sensor_by_code.get(code)
                    target_unit = spec.unit or (sensor.unit if sensor else "")
                    current = existing_by_code.get(code)
                    if current is not None:
                        spec_unchanged = (
                            current.function_code == spec.function_code
                            and current.register_address == spec.register_address
                            and current.register_count == spec.register_count
                            and current.data_type == spec.data_type
                            and current.byte_order == spec.byte_order
                            and current.word_order == spec.word_order
                            and math.isclose(current.scale, spec.scale, rel_tol=0.0, abs_tol=1e-12)
                            and math.isclose(current.offset, spec.offset, rel_tol=0.0, abs_tol=1e-12)
                            and current.unit == target_unit
                            and current.is_enabled == spec.is_enabled
                        )
                        current.sensor_id = sensor.id if sensor else None
                        current.sensor_code = code
                        current.function_code = spec.function_code
                        current.register_address = spec.register_address
                        current.register_count = spec.register_count
                        current.data_type = spec.data_type
                        current.byte_order = spec.byte_order
                        current.word_order = spec.word_order
                        current.scale = spec.scale
                        current.offset = spec.offset
                        current.unit = target_unit
                        current.is_enabled = spec.is_enabled
                        if not spec_unchanged:
                            current.last_raw_registers_json = []
                            current.last_decoded_value = None
                            current.last_read_at = None
                            current.last_error = None
                    else:
                        self._session.add(
                            ModbusRegisterMapping(
                                profile_id=profile.id,
                                sensor_id=sensor.id if sensor else None,
                                sensor_code=code,
                                function_code=spec.function_code,
                                register_address=spec.register_address,
                                register_count=spec.register_count,
                                data_type=spec.data_type,
                                byte_order=spec.byte_order,
                                word_order=spec.word_order,
                                scale=spec.scale,
                                offset=spec.offset,
                                unit=target_unit,
                                is_enabled=spec.is_enabled,
                            )
                        )
                for stale in existing_maps:
                    if stale.sensor_code.upper() not in keep_codes:
                        await self._session.delete(stale)
                await self._session.flush()
            else:
                for stale in existing_maps:
                    await self._session.delete(stale)
                await self._session.flush()

                for spec in specs:
                    code = spec.sensor_code.upper()
                    hint_id = hints.get(code)
                    sensor = (
                        sensor_by_cloud_id.get(hint_id)
                        if hint_id
                        else None
                    ) or sensor_by_code.get(code)
                    self._session.add(
                        ModbusRegisterMapping(
                            profile_id=profile.id,
                            sensor_id=sensor.id if sensor else None,
                            sensor_code=code,
                            function_code=spec.function_code,
                            register_address=spec.register_address,
                            register_count=spec.register_count,
                            data_type=spec.data_type,
                            byte_order=spec.byte_order,
                            word_order=spec.word_order,
                            scale=spec.scale,
                            offset=spec.offset,
                            unit=spec.unit or (sensor.unit if sensor else ""),
                            is_enabled=spec.is_enabled,
                        )
                    )
        return profile

    async def get_modbus_profile(self, device_id: str) -> ModbusProfileRead:
        device = await self._get_device_full(device_id)
        if device.industrial_profile is None:
            raise RuntimeNotFoundError(f"Modbus TCP profile not configured for '{device_id}'")
        live = self._manager.get_runner_health(device.id, self._manager._resolve_device_protocol(device), ProtocolType.MODBUS)
        result = self._to_modbus_profile_read(
            device.industrial_profile,
            modbus_server_running=bool(live.get("modbus_server_running", False)),
        )
        assert result is not None
        await self._session.commit()
        return result

    async def configure_modbus_profile(
        self,
        device_id: str,
        payload: ModbusConfigUpdateRequest,
    ) -> ModbusProfileRead:
        if not payload.read_only:
            raise RuntimeValidationError("Gateway Modbus operations are restricted to read-only (FC03/FC04)")
        device = await self._get_device_full(device_id)
        device.source_protocol = ProtocolType.MODBUS
        existing = device.industrial_profile
        profile = await self._ensure_modbus_profile(
            device,
            host=payload.host or (existing.host if existing else self._settings.default_modbus_host),
            port=payload.port or (existing.port if existing else self._settings.default_modbus_port),
            unit_id=payload.unit_id if payload.unit_id is not None else (existing.unit_id if existing else 1),
            poll_interval_sec=payload.poll_interval_sec or (existing.poll_interval_sec if existing else 5.0),
            timeout_sec=payload.timeout_sec or (existing.timeout_sec if existing else self._settings.default_modbus_timeout_sec),
            server_enabled=payload.server_enabled if payload.server_enabled is not None else (existing.server_enabled if existing else True),
            register_inputs=payload.register_mappings,
        )
        if payload.profile_name:
            profile.profile_name = payload.profile_name
        profile.config_source = "LOCAL_OVERRIDE"
        profile.sync_status = "LOCAL_OVERRIDE"
        profile.last_sync_error = None
        profile.machine_connection_state = ConnectionState.DISCONNECTED
        profile.last_error = None
        await self._session.commit()
        await self._manager.reset_southbound_on_config_change(device.id)
        return await self.get_modbus_profile(device.id)

    async def poll_modbus_once(self, device_id: str) -> ModbusProfileRead:
        device = await self._get_device_full(device_id)
        await self._manager.poll_southbound_once(device.id)
        return await self.get_modbus_profile(device.id)

    def _resolve_device_http_sync_settings(self, device: VirtualDevice) -> tuple[str, str, bool | str]:
        meta = device.metadata_json or {}
        http_meta = meta.get("http") if isinstance(meta.get("http"), dict) else {}
        ws_meta = meta.get("websocket") if isinstance(meta.get("websocket"), dict) else {}
        coap_meta = meta.get("coap") if isinstance(meta.get("coap"), dict) else {}
        cloud_conn: CloudConnection | None = (
            device.gateway.cloud_connection if device.gateway else None
        )
        base_url = str(
            http_meta.get("base_url")
            or ws_meta.get("base_url")
            or coap_meta.get("base_url")
            or (cloud_conn.base_url if cloud_conn else "")
        ).strip().rstrip("/")
        if not base_url:
            raise RuntimeValidationError(
                "No PC1 HTTPS base_url configured on device or parent cloud connection"
            )
        api_prefix = str(
            http_meta.get("api_prefix")
            or (cloud_conn.api_prefix if cloud_conn else "/api/v1")
        ).strip("/")
        prefix = f"/{api_prefix}" if api_prefix else ""

        verify_tls = bool(
            http_meta.get(
                "verify_tls",
                cloud_conn.verify_tls if cloud_conn else self._settings.cloud_verify_tls,
            )
        )
        allow_insecure_http = bool(http_meta.get("allow_insecure_http", False))
        if base_url.startswith("http://") and verify_tls and not allow_insecure_http:
            raise ModbusSyncAuthError(
                "Refusing to send X-Device-Key over unencrypted HTTP when verify_tls is enabled"
            )

        if not verify_tls:
            verify: bool | str = False
        else:
            ca_path = (
                http_meta.get("ca_cert_path")
                or (cloud_conn.ca_cert_path if cloud_conn else None)
            )
            if not ca_path:
                default_ca = self._settings.resolve_path(
                    self._settings.certificates_dir / "localiot-ca.crt"
                )
                ca_path = str(default_ca) if default_ca.is_file() else None
            if ca_path:
                try:
                    verify = str(self._security.validate_ca_cert_path(str(ca_path)))
                except FileNotFoundError as exc:
                    raise RuntimeValidationError(str(exc)) from exc
            else:
                verify = True

        return base_url, prefix, verify

    @staticmethod
    def _require_strict_int(
        value: Any,
        field_name: str,
        *,
        min_value: int | None = None,
        max_value: int | None = None,
    ) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise RuntimeValidationError(f"Invalid {field_name}: expected integer")
        if min_value is not None and value < min_value:
            raise RuntimeValidationError(f"Invalid {field_name}={value}: must be >= {min_value}")
        if max_value is not None and value > max_value:
            raise RuntimeValidationError(f"Invalid {field_name}={value}: must be <= {max_value}")
        return value

    @staticmethod
    def _require_finite_float(
        value: Any,
        field_name: str,
        *,
        min_value: float | None = None,
        max_value: float | None = None,
        non_zero: bool = False,
    ) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise RuntimeValidationError(f"Invalid {field_name}: expected finite number")
        num = float(value)
        if not math.isfinite(num):
            raise RuntimeValidationError(f"Invalid {field_name}: must be finite")
        if non_zero and num == 0.0:
            raise RuntimeValidationError(f"Invalid {field_name}: must be non-zero")
        if min_value is not None and num < min_value:
            raise RuntimeValidationError(f"Invalid {field_name}={num}: must be >= {min_value}")
        if max_value is not None and num > max_value:
            raise RuntimeValidationError(f"Invalid {field_name}={num}: must be <= {max_value}")
        return num

    @staticmethod
    def _require_non_empty_str(
        value: Any,
        field_name: str,
        *,
        max_len: int = 255,
        no_whitespace: bool = False,
    ) -> str:
        if not isinstance(value, str):
            raise RuntimeValidationError(f"Invalid {field_name}: expected non-empty string")
        cleaned = value.strip()
        if not cleaned or len(cleaned) > max_len:
            raise RuntimeValidationError(
                f"Invalid {field_name}: must be 1..{max_len} non-empty characters"
            )
        if no_whitespace and any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
            raise RuntimeValidationError(
                f"Invalid {field_name}: must not contain whitespace or control characters"
            )
        return cleaned

    @staticmethod
    def _resolve_consistent_value(
        field_name: str,
        candidates: list[Any],
        *,
        float_tol: float | None = None,
    ) -> Any:
        present = [c for c in candidates if c is not None]
        if not present:
            return None
        first = present[0]
        for other in present[1:]:
            if float_tol is not None:
                if not math.isclose(float(first), float(other), rel_tol=0.0, abs_tol=float_tol):
                    raise RuntimeValidationError(
                        f"Conflicting {field_name} values in PC1 modbus-profile ({first} vs {other})"
                    )
            elif other != first:
                raise RuntimeValidationError(
                    f"Conflicting {field_name} values in PC1 modbus-profile ({first!r} vs {other!r})"
                )
        return first

    @classmethod
    def _parse_pc1_modbus_profile(
        cls,
        body: Any,
        expected_device_ids: set[str],
        *,
        expected_device_codes: set[str] | None = None,
        expected_gateway_ids: set[str] | None = None,
        local_sensors: list[VirtualSensor] | None = None,
    ) -> tuple[dict[str, Any], list[ModbusRegisterSpec]]:
        if not isinstance(body, dict):
            raise RuntimeValidationError("PC1 modbus-profile response must be a JSON object")

        remote_dev_id = body.get("device_id") if body.get("device_id") is not None else body.get("id")
        if remote_dev_id is not None:
            remote_dev_id_str = cls._require_non_empty_str(remote_dev_id, "device_id", max_len=128)
            if remote_dev_id_str not in expected_device_ids:
                raise RuntimeValidationError(
                    f"PC1 modbus-profile device_id '{remote_dev_id_str}' does not match target device"
                )

        remote_dev_code = body.get("device_code")
        if remote_dev_code is not None:
            remote_dev_code_str = cls._require_non_empty_str(remote_dev_code, "device_code", max_len=128)
            if expected_device_codes and remote_dev_code_str not in expected_device_codes:
                raise RuntimeValidationError(
                    f"PC1 modbus-profile device_code '{remote_dev_code_str}' does not match target device"
                )

        remote_gw_id = body.get("gateway_id")
        if remote_gw_id is not None:
            remote_gw_id_str = cls._require_non_empty_str(remote_gw_id, "gateway_id", max_len=128)
            if expected_gateway_ids and remote_gw_id_str not in expected_gateway_ids:
                raise RuntimeValidationError(
                    f"PC1 modbus-profile gateway_id '{remote_gw_id_str}' does not match device gateway"
                )

        if "read_only" in body and body["read_only"] is not None:
            if not isinstance(body["read_only"], bool) or body["read_only"] is False:
                raise RuntimeValidationError(
                    "PC1 modbus-profile disabled read_only mode; gateway requires FC03/FC04 read-only"
                )

        equipment_protocol = body.get("equipment_protocol")
        if equipment_protocol is not None:
            eq_proto_str = cls._require_non_empty_str(
                equipment_protocol, "equipment_protocol", max_len=64
            ).upper()
            if eq_proto_str not in ("MODBUS", "MODBUS_TCP"):
                raise RuntimeValidationError(
                    f"Unsupported equipment_protocol '{eq_proto_str}' in PC1 modbus-profile"
                )
        else:
            eq_proto_str = None

        raw_modbus_tcp = body.get("modbus_tcp")
        if raw_modbus_tcp is not None and not isinstance(raw_modbus_tcp, dict):
            raise RuntimeValidationError("PC1 modbus-profile 'modbus_tcp' must be a JSON object")
        modbus_tcp = raw_modbus_tcp if isinstance(raw_modbus_tcp, dict) else {}

        raw_endpoint = body.get("endpoint")
        if raw_endpoint is not None and not isinstance(raw_endpoint, dict):
            raise RuntimeValidationError("PC1 modbus-profile 'endpoint' must be a JSON object")
        endpoint = raw_endpoint if isinstance(raw_endpoint, dict) else {}

        # Validate and normalize endpoint host, port, unit ID, and polling config across all supported shapes
        host_candidates = [
            cls._require_non_empty_str(val, "host", max_len=255, no_whitespace=True)
            for val in (
                modbus_tcp.get("host"),
                endpoint.get("host"),
                body.get("host"),
                body.get("modbus_host"),
                body.get("ip_address"),
            )
            if val is not None
        ]
        resolved_host = cls._resolve_consistent_value("host", host_candidates)

        port_candidates = [
            cls._require_strict_int(val, "port", min_value=1, max_value=65535)
            for val in (
                modbus_tcp.get("port"),
                endpoint.get("port"),
                body.get("port"),
                body.get("modbus_port"),
            )
            if val is not None
        ]
        resolved_port = cls._resolve_consistent_value("port", port_candidates)

        unit_id_candidates = [
            cls._require_strict_int(val, "unit_id", min_value=0, max_value=247)
            for val in (
                modbus_tcp.get("unit_id"),
                endpoint.get("unit_id"),
                body.get("unit_id"),
                body.get("slave_id"),
            )
            if val is not None
        ]
        resolved_unit_id = cls._resolve_consistent_value("unit_id", unit_id_candidates)

        default_fc_candidates = [
            cls._require_strict_int(val, "modbus_tcp.function_code", min_value=3, max_value=4)
            for val in (modbus_tcp.get("function_code"), endpoint.get("function_code"))
            if val is not None
        ]
        resolved_default_fc = cls._resolve_consistent_value("function_code", default_fc_candidates)

        poll_candidates = [
            cls._require_finite_float(val, "polling_interval_sec", min_value=1.0, max_value=3600.0)
            for val in (
                modbus_tcp.get("polling_interval_sec"),
                modbus_tcp.get("poll_interval_sec"),
                endpoint.get("polling_interval_sec"),
                endpoint.get("poll_interval_sec"),
                body.get("polling_interval_sec"),
                body.get("poll_interval_sec"),
            )
            if val is not None
        ]
        resolved_poll = cls._resolve_consistent_value("polling_interval_sec", poll_candidates, float_tol=1e-6)

        timeout_sec_candidates: list[float] = []
        raw_timeout_ms_values = [
            modbus_tcp.get("timeout_ms"),
            endpoint.get("timeout_ms"),
            body.get("timeout_ms"),
        ]
        resolved_timeout_ms: float | None = None
        validated_timeout_ms = [
            cls._require_finite_float(val, "timeout_ms", min_value=200.0, max_value=30000.0)
            for val in raw_timeout_ms_values
            if val is not None
        ]
        if validated_timeout_ms:
            resolved_timeout_ms = cls._resolve_consistent_value(
                "timeout_ms", validated_timeout_ms, float_tol=1.0
            )
            timeout_sec_candidates.append(resolved_timeout_ms / 1000.0)
        for val in (modbus_tcp.get("timeout_sec"), endpoint.get("timeout_sec"), body.get("timeout_sec")):
            if val is not None:
                timeout_sec_candidates.append(
                    cls._require_finite_float(val, "timeout_sec", min_value=0.2, max_value=30.0)
                )
        resolved_timeout_sec = cls._resolve_consistent_value(
            "timeout_sec", timeout_sec_candidates, float_tol=1e-3
        )

        retries_candidates = [
            cls._require_strict_int(val, "retries", min_value=0, max_value=10)
            for val in (modbus_tcp.get("retries"), endpoint.get("retries"), body.get("retries"))
            if val is not None
        ]
        resolved_retries = cls._resolve_consistent_value("retries", retries_candidates)

        server_enabled: bool | None = None
        if body.get("server_enabled") is not None:
            if not isinstance(body["server_enabled"], bool):
                raise RuntimeValidationError("Invalid server_enabled: expected boolean")
            server_enabled = body["server_enabled"]

        profile_addressing_convention: str | None = None
        for key in ("addressing_convention", "addressing_mode"):
            raw_conv = body.get(key) if body.get(key) is not None else modbus_tcp.get(key)
            if raw_conv is not None:
                profile_addressing_convention = cls._require_non_empty_str(raw_conv, key, max_len=64)
                break
        profile_zero_based: bool | None = None
        if "zero_based" in body and body["zero_based"] is not None:
            if not isinstance(body["zero_based"], bool):
                raise RuntimeValidationError("Invalid zero_based: expected boolean")
            profile_zero_based = body["zero_based"]
        elif "zero_based" in modbus_tcp and modbus_tcp["zero_based"] is not None:
            if not isinstance(modbus_tcp["zero_based"], bool):
                raise RuntimeValidationError("Invalid modbus_tcp.zero_based: expected boolean")
            profile_zero_based = modbus_tcp["zero_based"]

        # Extract mappings with PC1's actual `sensor_mappings` preferred, while preserving compatibility
        source_schema: str | None = None
        raw_maps: Any = None
        for candidate_key in ("sensor_mappings", "register_mappings", "mappings", "sensors"):
            if body.get(candidate_key) is not None:
                source_schema = candidate_key
                raw_maps = body[candidate_key]
                break

        mapping_entries: list[dict[str, Any]] = []
        if source_schema is None:
            raise RuntimeValidationError(
                "PC1 modbus-profile response contained no sensor_mappings or register_mappings"
            )
        if isinstance(raw_maps, list):
            for item in raw_maps:
                if not isinstance(item, dict):
                    raise RuntimeValidationError("Each Modbus mapping entry must be an object")
                mapping_entries.append(dict(item))
        elif isinstance(raw_maps, dict):
            for sensor_key, item in raw_maps.items():
                if not isinstance(item, dict):
                    raise RuntimeValidationError(
                        f"Modbus mapping for '{sensor_key}' must be an object"
                    )
                entry = dict(item)
                entry.setdefault("sensor_code", str(sensor_key))
                mapping_entries.append(entry)
        else:
            raise RuntimeValidationError(
                f"PC1 modbus-profile '{source_schema}' must be a list or object"
            )

        if not mapping_entries:
            raise RuntimeValidationError(
                f"PC1 modbus-profile contained zero mappings in '{source_schema}'"
            )

        # Require complete endpoint metadata when parsing PC1's structured `sensor_mappings` / `modbus_tcp`
        if source_schema == "sensor_mappings" or raw_modbus_tcp is not None:
            missing_endpoint = [
                name
                for name, val in (
                    ("host", resolved_host),
                    ("port", resolved_port),
                    ("unit_id", resolved_unit_id),
                    ("polling_interval_sec", resolved_poll),
                )
                if val is None
            ]
            if missing_endpoint:
                raise RuntimeValidationError(
                    f"PC1 modbus-profile missing required endpoint field(s): {', '.join(missing_endpoint)}"
                )

        local_by_cloud_id = {
            s.cloud_sensor_id: s for s in (local_sensors or []) if s.cloud_sensor_id
        }
        local_by_code = {s.sensor_code.upper(): s for s in (local_sensors or [])}

        validated_specs: list[ModbusRegisterSpec] = []
        seen_sensor_codes: set[str] = set()
        seen_sensor_ids: set[str] = set()
        mapping_unit_ids: set[int] = set()
        occupied_ranges: dict[tuple[int, int], list[tuple[int, int, str]]] = {}
        sensor_id_hints: dict[str, str] = {}
        sensor_mapping_metadata: list[dict[str, Any]] = []
        saw_register_offset = False

        for raw_entry in mapping_entries:
            raw_code = (
                raw_entry.get("sensor_code")
                if raw_entry.get("sensor_code") is not None
                else (
                    raw_entry.get("code")
                    if raw_entry.get("code") is not None
                    else raw_entry.get("sensor")
                )
            )
            if raw_code is None:
                raise RuntimeValidationError("Modbus mapping entry missing sensor_code")
            sensor_code = cls._require_non_empty_str(raw_code, "sensor_code", max_len=64).upper()
            if sensor_code in seen_sensor_codes:
                raise RuntimeValidationError(
                    f"Duplicate sensor_code '{sensor_code}' in PC1 modbus-profile"
                )
            seen_sensor_codes.add(sensor_code)

            raw_sensor_id = raw_entry.get("sensor_id")
            sensor_id_str: str | None = None
            if raw_sensor_id is not None:
                sensor_id_str = cls._require_non_empty_str(
                    raw_sensor_id, f"sensor_id for {sensor_code}", max_len=128
                )
                if sensor_id_str in seen_sensor_ids:
                    raise RuntimeValidationError(
                        f"Duplicate sensor_id '{sensor_id_str}' in PC1 modbus-profile"
                    )
                seen_sensor_ids.add(sensor_id_str)
                sensor_id_hints[sensor_code] = sensor_id_str

                # Cross-check sensor identity against local VirtualSensor metadata if present
                by_id = local_by_cloud_id.get(sensor_id_str)
                if by_id is not None and by_id.sensor_code.upper() != sensor_code:
                    raise RuntimeValidationError(
                        f"PC1 sensor_id '{sensor_id_str}' maps to '{sensor_code}' remotely but '{by_id.sensor_code}' locally"
                    )
                by_code = local_by_code.get(sensor_code)
                if by_code is not None and by_code.cloud_sensor_id and by_code.cloud_sensor_id != sensor_id_str:
                    raise RuntimeValidationError(
                        f"PC1 sensor_code '{sensor_code}' has sensor_id '{sensor_id_str}' remotely but '{by_code.cloud_sensor_id}' locally"
                    )

            raw_fc = raw_entry.get("function_code")
            if raw_fc is None:
                fc = resolved_default_fc if resolved_default_fc is not None else 3
            else:
                fc = cls._require_strict_int(raw_fc, f"function_code for {sensor_code}")
            if fc not in (3, 4):
                raise RuntimeValidationError(
                    f"Unsupported function_code {fc} for {sensor_code}; only FC03/FC04 allowed"
                )

            raw_entry_unit_id = raw_entry.get("unit_id")
            if raw_entry_unit_id is not None:
                entry_unit_id = cls._require_strict_int(
                    raw_entry_unit_id, f"unit_id for {sensor_code}", min_value=0, max_value=247
                )
                if resolved_unit_id is not None and entry_unit_id != resolved_unit_id:
                    raise RuntimeValidationError(
                        f"Inconsistent unit_id={entry_unit_id} for {sensor_code} (endpoint unit_id={resolved_unit_id})"
                    )
                mapping_unit_ids.add(entry_unit_id)
                effective_unit_id = entry_unit_id
            else:
                effective_unit_id = resolved_unit_id if resolved_unit_id is not None else 1

            if "register_address" not in raw_entry or raw_entry["register_address"] is None:
                raise RuntimeValidationError(f"Missing register_address for {sensor_code}")
            base_addr = cls._require_strict_int(
                raw_entry["register_address"],
                f"register_address for {sensor_code}",
                min_value=0,
                max_value=65535,
            )

            has_register_offset = "register_offset" in raw_entry and raw_entry["register_offset"] is not None
            if has_register_offset:
                saw_register_offset = True
                offset_addr = cls._require_strict_int(
                    raw_entry["register_offset"],
                    f"register_offset for {sensor_code}",
                    min_value=0,
                    max_value=65535,
                )
            else:
                offset_addr = 0

            entry_zero_based = raw_entry.get("zero_based")
            if entry_zero_based is not None and not isinstance(entry_zero_based, bool):
                raise RuntimeValidationError(f"Invalid zero_based for {sensor_code}: expected boolean")
            effective_zero_based = entry_zero_based if entry_zero_based is not None else profile_zero_based
            if effective_zero_based is False and base_addr == 0:
                raise RuntimeValidationError(
                    f"Inconsistent 1-based addressing with register_address=0 for {sensor_code}"
                )

            addr = base_addr + offset_addr
            if addr < 0 or addr > 65535:
                raise RuntimeValidationError(
                    f"Effective register address {addr} out of bounds for {sensor_code}"
                )

            if "data_type" in raw_entry:
                if raw_entry["data_type"] is None:
                    raise RuntimeValidationError(f"Missing data_type for {sensor_code}")
                data_type = cls._require_non_empty_str(
                    raw_entry["data_type"], f"data_type for {sensor_code}", max_len=32
                ).lower()
            elif source_schema == "sensor_mappings":
                raise RuntimeValidationError(f"Missing data_type for {sensor_code}")
            else:
                data_type = "int16"
            if data_type not in ("int16", "uint16", "int32", "uint32", "float32"):
                raise RuntimeValidationError(f"Unsupported data_type '{data_type}' for {sensor_code}")

            expected_count = 2 if data_type in ("int32", "uint32", "float32") else 1
            if "register_count" in raw_entry and raw_entry["register_count"] is not None:
                reg_count = cls._require_strict_int(
                    raw_entry["register_count"],
                    f"register_count for {sensor_code}",
                    min_value=1,
                    max_value=2,
                )
                if reg_count != expected_count:
                    raise RuntimeValidationError(
                        f"Mismatched register_count={reg_count} for {sensor_code} data_type={data_type} (expected {expected_count})"
                    )
            else:
                reg_count = expected_count

            if addr + reg_count > 65536:
                raise RuntimeValidationError(
                    f"Register span [{addr}, {addr + reg_count - 1}] overflows 16-bit Modbus space for {sensor_code}"
                )

            raw_scale = raw_entry["scale"] if "scale" in raw_entry else 1.0
            raw_offset = raw_entry["offset"] if "offset" in raw_entry else 0.0
            scale = cls._require_finite_float(raw_scale, f"scale for {sensor_code}", non_zero=True)
            offset = cls._require_finite_float(raw_offset, f"offset for {sensor_code}")

            unit = raw_entry.get("unit")
            if unit is None:
                unit = ""
            if not isinstance(unit, str):
                raise RuntimeValidationError(f"Invalid unit for {sensor_code}")

            if "byte_order" in raw_entry and raw_entry["byte_order"] is not None:
                byte_order = cls._require_non_empty_str(
                    raw_entry["byte_order"], f"byte_order for {sensor_code}", max_len=16
                ).lower()
            else:
                byte_order = "big"
            if byte_order not in ("big", "little"):
                raise RuntimeValidationError(f"Invalid byte_order '{byte_order}' for {sensor_code}")

            if "word_order" in raw_entry and raw_entry["word_order"] is not None:
                word_order = cls._require_non_empty_str(
                    raw_entry["word_order"], f"word_order for {sensor_code}", max_len=16
                ).lower()
            else:
                word_order = "big"
            if word_order not in ("big", "little"):
                raise RuntimeValidationError(f"Invalid word_order '{word_order}' for {sensor_code}")

            if "is_enabled" in raw_entry and raw_entry["is_enabled"] is not None:
                if not isinstance(raw_entry["is_enabled"], bool):
                    raise RuntimeValidationError(f"Invalid is_enabled for {sensor_code}: expected boolean")
                is_enabled = raw_entry["is_enabled"]
            else:
                is_enabled = True

            entry_poll_val = (
                raw_entry.get("polling_interval_sec")
                if raw_entry.get("polling_interval_sec") is not None
                else raw_entry.get("poll_interval_sec")
            )
            entry_poll = (
                cls._require_finite_float(
                    entry_poll_val,
                    f"polling_interval_sec for {sensor_code}",
                    min_value=1.0,
                    max_value=3600.0,
                )
                if entry_poll_val is not None
                else None
            )

            # Reject overlapping register spans sharing the same (unit_id, function_code)
            range_key = (effective_unit_id, fc)
            new_start = addr
            new_end = addr + reg_count
            for existing_start, existing_end, existing_code in occupied_ranges.get(range_key, []):
                if new_start < existing_end and existing_start < new_end:
                    raise RuntimeValidationError(
                        f"Overlapping Modbus register range for {sensor_code} [{new_start}..{new_end - 1}] "
                        f"and {existing_code} [{existing_start}..{existing_end - 1}] on FC{fc:02d} unit_id={effective_unit_id}"
                    )
            occupied_ranges.setdefault(range_key, []).append((new_start, new_end, sensor_code))

            try:
                spec = ModbusRegisterSpec.model_validate(
                    {
                        "sensor_code": sensor_code,
                        "function_code": fc,
                        "register_address": addr,
                        "register_count": reg_count,
                        "data_type": data_type,
                        "byte_order": byte_order,
                        "word_order": word_order,
                        "scale": scale,
                        "offset": offset,
                        "unit": unit,
                        "is_enabled": is_enabled,
                    }
                )
            except Exception as exc:
                raise RuntimeValidationError(
                    f"Invalid Modbus mapping for {sensor_code}: {exc}"
                ) from exc
            validated_specs.append(spec)

            mapping_meta: dict[str, Any] = {
                "sensor_code": sensor_code,
                "register_address": base_addr,
                "register_offset": offset_addr,
                "effective_address": addr,
                "register_count": reg_count,
                "function_code": fc,
                "unit_id": effective_unit_id,
                "data_type": data_type,
                "byte_order": byte_order,
                "word_order": word_order,
                "scale": scale,
                "offset": offset,
                "unit": unit,
                "is_enabled": is_enabled,
            }
            if sensor_id_str is not None:
                mapping_meta["sensor_id"] = sensor_id_str
            if raw_entry.get("sensor_name") is not None:
                mapping_meta["sensor_name"] = str(raw_entry["sensor_name"])
            if raw_entry.get("sensor_type") is not None:
                mapping_meta["sensor_type"] = str(raw_entry["sensor_type"])
            if entry_poll is not None:
                mapping_meta["polling_interval_sec"] = entry_poll
            if raw_entry.get("addressing_convention") is not None:
                mapping_meta["addressing_convention"] = str(raw_entry["addressing_convention"])
            elif raw_entry.get("addressing_mode") is not None:
                mapping_meta["addressing_convention"] = str(raw_entry["addressing_mode"])
            if effective_zero_based is not None:
                mapping_meta["zero_based"] = effective_zero_based
            sensor_mapping_metadata.append(mapping_meta)

        if len(mapping_unit_ids) > 1:
            raise RuntimeValidationError(
                f"Inconsistent unit_id values across PC1 mappings: {sorted(mapping_unit_ids)}"
            )
        if resolved_unit_id is None and len(mapping_unit_ids) == 1:
            resolved_unit_id = next(iter(mapping_unit_ids))

        addressing_convention = profile_addressing_convention
        if addressing_convention is None and saw_register_offset:
            addressing_convention = "ZERO_BASED_REGISTER_OFFSET"

        profile_meta: dict[str, Any] = {}
        if body.get("profile_name"):
            profile_meta["profile_name"] = cls._require_non_empty_str(
                body["profile_name"], "profile_name", max_len=120
            )
        elif body.get("device_name"):
            profile_meta["profile_name"] = f"{cls._require_non_empty_str(body['device_name'], 'device_name', max_len=100)} Modbus TCP"
        if resolved_host is not None:
            profile_meta["host"] = resolved_host
        if resolved_port is not None:
            profile_meta["port"] = resolved_port
        if resolved_unit_id is not None:
            profile_meta["unit_id"] = resolved_unit_id
        if resolved_poll is not None:
            profile_meta["poll_interval_sec"] = resolved_poll
        if resolved_timeout_sec is not None:
            profile_meta["timeout_sec"] = resolved_timeout_sec
        if server_enabled is not None:
            profile_meta["server_enabled"] = server_enabled
        if sensor_id_hints:
            profile_meta["sensor_id_hints"] = sensor_id_hints

        pc1_endpoint_meta: dict[str, Any] = {}
        if resolved_host is not None:
            pc1_endpoint_meta["host"] = resolved_host
        if resolved_port is not None:
            pc1_endpoint_meta["port"] = resolved_port
        if resolved_unit_id is not None:
            pc1_endpoint_meta["unit_id"] = resolved_unit_id
        if resolved_default_fc is not None:
            pc1_endpoint_meta["function_code"] = resolved_default_fc
        if resolved_poll is not None:
            pc1_endpoint_meta["polling_interval_sec"] = resolved_poll
        if resolved_timeout_sec is not None:
            pc1_endpoint_meta["timeout_sec"] = resolved_timeout_sec
        if resolved_timeout_ms is not None:
            pc1_endpoint_meta["timeout_ms"] = int(round(resolved_timeout_ms))
        if resolved_retries is not None:
            pc1_endpoint_meta["retries"] = resolved_retries

        pc1_metadata: dict[str, Any] = {
            "source_schema": source_schema,
            "mapping_count": len(validated_specs),
            "modbus_tcp": pc1_endpoint_meta,
            "sensor_mapping_metadata": sensor_mapping_metadata,
        }
        if addressing_convention is not None:
            pc1_metadata["addressing_convention"] = addressing_convention
        if profile_zero_based is not None:
            pc1_metadata["zero_based"] = profile_zero_based
        if eq_proto_str is not None:
            pc1_metadata["equipment_protocol"] = eq_proto_str
        for meta_key in (
            "device_id",
            "device_code",
            "device_name",
            "gateway_id",
            "gateway_code",
            "device_category",
            "management_method",
            "communication_mode",
            "gateway_uplink_protocol",
            "mqtt_telemetry_topic",
            "mqtt_status_topic",
        ):
            if body.get(meta_key) is not None:
                pc1_metadata[meta_key] = body[meta_key]

        profile_meta["pc1_metadata"] = pc1_metadata
        return profile_meta, validated_specs

    async def sync_modbus_profile_from_cloud(self, device_id: str) -> ModbusProfileRead:
        """Synchronize Modbus register mappings from PC1 using X-Device-Key only."""
        device = await self._get_device_full(device_id)
        existing = device.industrial_profile
        cloud_device_id = device.cloud_device_id or device.id
        api_key = self._manager._retrieve_device_secret(device, "device_api_key")

        async def _record_sync_failure(status_label: str, reason: str) -> None:
            if existing is not None:
                existing.sync_status = status_label
                existing.last_sync_error = reason
            self._session.add(
                RuntimeLog(
                    level="WARNING",
                    module="modbus",
                    gateway_id=device.gateway_id,
                    device_id=device.id,
                    event_type="MODBUS_PROFILE_SYNC_FAILED",
                    message=reason,
                    details_json=self._security.redact_dict(
                        {"device_id": device.id, "sync_status": status_label}
                    ),
                )
            )
            await self._session.commit()

        if not api_key:
            reason = "Device X-Device-Key is not provisioned for Modbus profile sync"
            await _record_sync_failure("AUTH_FAILED", reason)
            raise ModbusSyncAuthError(reason)

        try:
            base_url, prefix, verify = self._resolve_device_http_sync_settings(device)
        except (RuntimeValidationError, ModbusSyncAuthError) as exc:
            status_label = "AUTH_FAILED" if isinstance(exc, ModbusSyncAuthError) else "FAILED"
            await _record_sync_failure(status_label, str(exc))
            raise

        url = f"{base_url}{prefix}/devices/{cloud_device_id}/modbus-profile"
        factory = self._http_client_factory or default_http_client_factory
        try:
            async with factory(verify, float(self._settings.cloud_timeout_seconds)) as client:
                response = await client.get(url, headers={"X-Device-Key": api_key})
        except (httpx.ConnectError, httpx.TimeoutException) as exc:
            reason = f"PC1 unreachable during Modbus profile sync: {exc}"
            await _record_sync_failure("UNREACHABLE", reason)
            raise ModbusSyncConnectionError(reason) from exc
        except httpx.HTTPError as exc:
            reason = f"HTTP error during Modbus profile sync: {exc}"
            await _record_sync_failure("FAILED", reason)
            raise ModbusSyncUpstreamError(reason) from exc

        if response.status_code in (401, 403):
            reason = f"PC1 rejected X-Device-Key with HTTP {response.status_code}"
            await _record_sync_failure("AUTH_FAILED", reason)
            raise ModbusSyncAuthError(reason)
        if response.status_code >= 400:
            reason = f"PC1 modbus-profile returned HTTP {response.status_code}"
            await _record_sync_failure("FAILED", reason)
            raise ModbusSyncUpstreamError(reason)

        try:
            body = response.json() if response.content else {}
            profile_meta, specs = self._parse_pc1_modbus_profile(
                body,
                expected_device_ids={device.id, cloud_device_id},
                expected_device_codes={device.code} if device.code else None,
                expected_gateway_ids=(
                    {device.gateway.cloud_gateway_id}
                    if device.gateway and device.gateway.cloud_gateway_id
                    else None
                ),
                local_sensors=list(device.sensors or []),
            )
        except ValueError as exc:
            reason = f"Invalid JSON in PC1 modbus-profile response: {exc}"
            await _record_sync_failure("VALIDATION_FAILED", reason)
            raise RuntimeValidationError(reason) from exc
        except RuntimeValidationError as exc:
            await _record_sync_failure("VALIDATION_FAILED", str(exc))
            raise

        sync_ts = utc_now()
        pc1_metadata = dict(profile_meta.get("pc1_metadata") or {})
        pc1_metadata["synced_at"] = sync_ts.isoformat()

        target_host = profile_meta.get("host") or (
            existing.host if existing else self._settings.default_modbus_host
        )
        target_port = profile_meta.get("port") or (
            existing.port if existing else self._settings.default_modbus_port
        )
        target_unit_id = (
            profile_meta["unit_id"]
            if profile_meta.get("unit_id") is not None
            else (existing.unit_id if existing else 1)
        )
        target_poll = profile_meta.get("poll_interval_sec") or (
            existing.poll_interval_sec if existing else 5.0
        )
        target_timeout = profile_meta.get("timeout_sec") or (
            existing.timeout_sec if existing else self._settings.default_modbus_timeout_sec
        )
        target_server_enabled = (
            profile_meta["server_enabled"]
            if profile_meta.get("server_enabled") is not None
            else (existing.server_enabled if existing else True)
        )

        try:
            device.source_protocol = ProtocolType.MODBUS
            profile = await self._ensure_modbus_profile(
                device,
                host=target_host,
                port=target_port,
                unit_id=target_unit_id,
                poll_interval_sec=target_poll,
                timeout_sec=target_timeout,
                server_enabled=target_server_enabled,
                register_inputs=specs,
                config_json_patch={"pc1_modbus_profile": pc1_metadata},
                sensor_id_hints=profile_meta.get("sensor_id_hints"),
                preserve_unchanged_diagnostics=True,
            )
            if profile_meta.get("profile_name"):
                profile.profile_name = profile_meta["profile_name"]
            profile.last_synced_at = sync_ts
            profile.sync_status = "SYNCED"
            profile.last_sync_error = None
            profile.config_source = "PC1_DEVICE_API"
            profile.last_error = None

            self._session.add(
                RuntimeLog(
                    level="INFO",
                    module="modbus",
                    gateway_id=device.gateway_id,
                    device_id=device.id,
                    event_type="MODBUS_PROFILE_SYNCED",
                    message=(
                        f"Synchronized {len(specs)} Modbus register mapping(s) from PC1 "
                        f"({pc1_metadata.get('source_schema', 'unknown')}) via X-Device-Key"
                    ),
                    details_json={
                        "device_id": device.id,
                        "mapping_count": len(specs),
                        "source_schema": pc1_metadata.get("source_schema"),
                        "config_source": "PC1_DEVICE_API",
                        "synced_at": sync_ts.isoformat(),
                        "host": target_host,
                        "port": target_port,
                        "unit_id": target_unit_id,
                        "poll_interval_sec": target_poll,
                        "timeout_sec": target_timeout,
                    },
                )
            )
            await self._session.commit()
        except Exception:
            await self._session.rollback()
            raise

        await self._manager.reset_southbound_on_config_change(device.id)
        return await self.get_modbus_profile(device.id)
