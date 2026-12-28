"""Concurrent simulation runtime manager, multi-protocol adapter supervisor, and scheduler."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import logging
import math
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import selectinload

from app.core.config import Settings
from app.core.events import EventBus, SimulatorEvent
from app.core.security import SecurityManager
from app.database.models.base import (
    AcquisitionSource,
    AdminState,
    ConnectionState,
    DeliveryState,
    OperatingState,
    ProtocolDirection,
    ProtocolType,
    RuntimeStatus,
    utc_now,
)
from app.database.models.cloud import CloudConnection
from app.database.models.edge import (
    IndustrialDeviceProfile,
    ModbusRegisterMapping,
    SimulationRuntime,
    VirtualDevice,
    VirtualGateway,
    VirtualSensor,
)
from app.database.models.operations import FaultProfile, RuntimeLog
from app.protocols.base import (
    AdapterStatus,
    BaseProtocolAdapter,
    CloudCommandEnvelope,
    ProtocolCapability,
    UnifiedTelemetryEvent,
)
from app.protocols.coap.adapter import CoapAdapterError, CoapAuthError, CoapExchangeFn, CoapSecurityError
from app.protocols.http.adapter import HttpAdapterClientFactory, HttpAdapterError, HttpAuthError
from app.protocols.modbus.client import ModbusAdapterError, ModbusClientFactory, ModbusConnectionError
from app.protocols.modbus.codec import ModbusRegisterSpec, parse_register_specs
from app.protocols.modbus.server import VirtualModbusTcpServer
from app.protocols.mqtt.adapter import MqttAdapterError, MqttAuthError, MqttClientFactory
from app.protocols.registry import ProtocolRegistry, create_default_registry
from app.protocols.southbound import (
    BaseSouthboundAdapter,
    SouthboundHealth,
    SouthboundProtocolRegistry,
    create_southbound_registry,
)
from app.protocols.websocket.adapter import (
    WebSocketAdapterError,
    WebSocketAuthError,
    WebSocketConnector,
)
from app.runtime.commands import CommandProcessor
from app.runtime.outbox import TelemetryOutboxStore, validate_modbus_provenance
from app.simulation.generators.base import GenericWaveformGenerator
from app.simulation.hardware_models.printer_3d import Printer3DSimulator


logger = logging.getLogger(__name__)


class RuntimeNotFoundError(Exception):
    """Raised when a target virtual device or runtime does not exist."""


class DeviceRuntimeRunner:
    """Per-device concurrent asyncio runner managing simulation, outbox, and protocol transport."""

    def __init__(
        self,
        device_id: str,
        manager: "RuntimeManager",
    ) -> None:
        self.device_id = device_id
        self.manager = manager
        self.task: asyncio.Task[None] | None = None
        self.stop_event = asyncio.Event()
        self.wake_event = asyncio.Event()
        self.adapter: BaseProtocolAdapter | None = None
        self.southbound_adapter: BaseSouthboundAdapter | None = None
        self.modbus_server: VirtualModbusTcpServer | None = None
        self.protocol: ProtocolType = ProtocolType.MQTT
        self.southbound_protocol: ProtocolType | None = None
        self.backoff_attempt: int = 0
        self.next_reconnect_at: datetime | None = None
        self.southbound_backoff_attempt: int = 0
        self.southbound_next_reconnect_at: datetime | None = None
        self.last_sample_monotonic: float | None = None
        self.last_heartbeat_monotonic: float | None = None
        self.last_ack_state: str | None = None
        self.last_stream_id: str | None = None
        self.last_duplicate: bool = False
        self.downstream_persisted: bool = False

    def wake(self) -> None:
        self.wake_event.set()

    def is_alive(self) -> bool:
        return self.task is not None and not self.task.done()


class RuntimeManager:
    """Coordinates multiple independent virtual devices across northbound protocol adapters."""

    def __init__(
        self,
        *,
        session_factory: async_sessionmaker[AsyncSession],
        security_manager: SecurityManager,
        event_bus: EventBus,
        settings: Settings,
        protocol_registry: ProtocolRegistry | None = None,
        southbound_registry: SouthboundProtocolRegistry | None = None,
        mqtt_client_factory: MqttClientFactory | None = None,
        http_client_factory: HttpAdapterClientFactory | None = None,
        ws_connector: WebSocketConnector | None = None,
        coap_exchange_fn: CoapExchangeFn | None = None,
        modbus_client_factory: ModbusClientFactory | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._security = security_manager
        self._events = event_bus
        self._settings = settings
        self._registry = protocol_registry or create_default_registry()
        self._southbound_registry = southbound_registry or create_southbound_registry()
        self._mqtt_client_factory = mqtt_client_factory
        self._http_client_factory = http_client_factory
        self._ws_connector = ws_connector
        self._coap_exchange_fn = coap_exchange_fn
        self._modbus_client_factory = modbus_client_factory
        self._outbox = TelemetryOutboxStore()
        self._commands = CommandProcessor(event_bus)
        self._runners: dict[str, DeviceRuntimeRunner] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._command_locks: dict[str, asyncio.Lock] = {}
        self._poll_locks: dict[str, asyncio.Lock] = {}
        self._manager_lock = asyncio.Lock()
        self._started = False

    def _get_lock(self, device_id: str) -> asyncio.Lock:
        lock = self._locks.get(device_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[device_id] = lock
        return lock

    def _get_command_lock(self, device_id: str) -> asyncio.Lock:
        lock = self._command_locks.get(device_id)
        if lock is None:
            lock = asyncio.Lock()
            self._command_locks[device_id] = lock
        return lock

    def _get_poll_lock(self, device_id: str) -> asyncio.Lock:
        lock = self._poll_locks.get(device_id)
        if lock is None:
            lock = asyncio.Lock()
            self._poll_locks[device_id] = lock
        return lock

    def active_runner_count(self) -> int:
        return sum(1 for runner in self._runners.values() if runner.is_alive())

    def get_adapter_readiness(self, protocol: ProtocolType) -> tuple[bool, bool, str]:
        desc = self._registry.get_descriptor(protocol)
        if desc is None:
            return False, False, f"Unknown protocol {protocol.value}"
        if not desc.implemented:
            return False, False, f"Adapter for {protocol.value} is not implemented"
        return desc.implemented, desc.operational, desc.readiness_message or "Implemented"

    def get_southbound_readiness(self, protocol: ProtocolType) -> tuple[bool, bool, str]:
        desc = self._southbound_registry.get_descriptor(protocol)
        if desc is None:
            return False, False, f"Unknown southbound protocol {protocol.value}"
        if not desc.implemented:
            return False, False, f"Southbound adapter for {protocol.value} is not implemented"
        return desc.implemented, desc.operational, desc.readiness_message or "Implemented"

    def get_runner_health(
        self,
        device_id: str,
        protocol: ProtocolType = ProtocolType.MQTT,
        southbound_protocol: ProtocolType | None = None,
    ) -> dict[str, Any]:
        runner = self._runners.get(device_id)
        effective_proto = runner.protocol if runner is not None else protocol
        effective_sb = runner.southbound_protocol if runner is not None else southbound_protocol
        implemented, operational, readiness_msg = self.get_adapter_readiness(effective_proto)
        sb_impl, sb_op, sb_msg = (
            self.get_southbound_readiness(effective_sb)
            if effective_sb is not None
            else (False, False, "")
        )
        if runner is None:
            return {
                "task_active": False,
                "protocol": effective_proto.value,
                "southbound_protocol": effective_sb.value if effective_sb else None,
                "adapter_implemented": implemented,
                "adapter_operational": operational,
                "readiness_message": readiness_msg,
                "southbound_implemented": sb_impl,
                "southbound_operational": sb_op,
                "southbound_readiness_message": sb_msg,
                "transport_connected": False,
                "mqtt_connected": False,
                "machine_connected": False,
                "modbus_server_running": False,
                "backoff_attempt": 0,
                "next_reconnect_at": None,
                "adapter_status": "DISCONNECTED",
                "last_adapter_error": None,
                "last_ack_state": None,
                "last_stream_id": None,
                "last_duplicate": False,
                "downstream_persisted": False,
                "tx_count": 0,
                "rx_count": 0,
                "retransmission_count": 0,
            }
        adapter = runner.adapter
        sb_adapter = runner.southbound_adapter
        connected = bool(adapter and adapter.is_connected())
        return {
            "task_active": runner.is_alive(),
            "protocol": effective_proto.value,
            "southbound_protocol": effective_sb.value if effective_sb else None,
            "adapter_implemented": implemented,
            "adapter_operational": operational,
            "readiness_message": readiness_msg,
            "southbound_implemented": sb_impl,
            "southbound_operational": sb_op,
            "southbound_readiness_message": sb_msg,
            "transport_connected": connected,
            "mqtt_connected": connected and effective_proto == ProtocolType.MQTT,
            "machine_connected": bool(sb_adapter and sb_adapter.is_connected()),
            "modbus_server_running": bool(runner.modbus_server and runner.modbus_server.is_running),
            "backoff_attempt": runner.backoff_attempt,
            "next_reconnect_at": runner.next_reconnect_at,
            "adapter_status": adapter._status.value if adapter else "DISCONNECTED",
            "last_adapter_error": adapter._last_error if adapter else None,
            "last_ack_state": runner.last_ack_state,
            "last_stream_id": runner.last_stream_id,
            "last_duplicate": runner.last_duplicate,
            "downstream_persisted": runner.downstream_persisted,
            "tx_count": adapter._tx_count if adapter else 0,
            "rx_count": adapter._rx_count if adapter else 0,
            "retransmission_count": adapter.retransmission_count if adapter else 0,
        }

    async def startup(self) -> None:
        """Reconcile persisted simulation runtimes on application startup without duplicates."""
        async with self._manager_lock:
            if self._started:
                return
            self._started = True

        if not self._settings.auto_resume_runtimes:
            return

        async with self._session_factory() as session:
            stmt = select(SimulationRuntime).where(
                SimulationRuntime.runtime_status.in_(
                    [RuntimeStatus.RUNNING, RuntimeStatus.PAUSED]
                )
            )
            runtimes = list((await session.execute(stmt)).scalars().all())

        for rt in runtimes:
            try:
                await self._ensure_runner(rt.device_id, target_status=rt.runtime_status)
            except Exception:
                logger.exception("Failed to recover runtime for device %s", rt.device_id)

    async def shutdown(self) -> None:
        """Gracefully stop all background runners and close active protocol sessions."""
        async with self._manager_lock:
            self._started = False
            runners = list(self._runners.values())
            self._runners.clear()

        for runner in runners:
            await self._stop_runner_task(runner)

        async with self._session_factory() as session:
            devices = list((await session.execute(select(VirtualDevice))).scalars().all())
            for dev in devices:
                if dev.connection_state != ConnectionState.DISCONNECTED:
                    dev.connection_state = ConnectionState.DISCONNECTED
            gateways = list((await session.execute(select(VirtualGateway))).scalars().all())
            for gw in gateways:
                if gw.connection_state != ConnectionState.DISCONNECTED:
                    gw.connection_state = ConnectionState.DISCONNECTED
            profiles = list((await session.execute(select(IndustrialDeviceProfile))).scalars().all())
            for prof in profiles:
                if prof.machine_connection_state != ConnectionState.DISCONNECTED:
                    prof.machine_connection_state = ConnectionState.DISCONNECTED
            await session.commit()

    async def _stop_runner_task(self, runner: DeviceRuntimeRunner) -> None:
        runner.stop_event.set()
        runner.wake()
        if runner.task is not None and not runner.task.done():
            runner.task.cancel()
            try:
                await runner.task
            except asyncio.CancelledError:
                pass
            except Exception:
                logger.exception("Error shutting down runner for %s", runner.device_id)
        if runner.southbound_adapter is not None:
            try:
                await runner.southbound_adapter.disconnect()
            except Exception:
                pass
            runner.southbound_adapter = None
        if runner.modbus_server is not None:
            try:
                await runner.modbus_server.stop()
            except Exception:
                pass
            runner.modbus_server = None
        if runner.adapter is not None:
            try:
                await runner.adapter.disconnect()
            except Exception:
                pass
            runner.adapter = None

    async def _load_device_and_runtime(
        self,
        session: AsyncSession,
        device_id: str,
    ) -> tuple[VirtualDevice, SimulationRuntime]:
        stmt = (
            select(VirtualDevice)
            .where(VirtualDevice.id == device_id)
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
        device = (await session.execute(stmt)).scalar_one_or_none()
        if device is None:
            raise RuntimeNotFoundError(f"Virtual device '{device_id}' not found")

        runtime = device.runtime
        if runtime is None:
            runtime = SimulationRuntime(
                device_id=device.id,
                runtime_status=RuntimeStatus.STOPPED,
                operating_state=OperatingState.IDLE,
                simulation_profile=device.device_type or "printer_3d",
                sampling_interval_sec=device.sampling_interval_sec or self._settings.default_sampling_interval_sec,
                heartbeat_interval_sec=self._settings.default_heartbeat_interval_sec,
                outbox_max_size=self._settings.outbox_max_size,
            )
            session.add(runtime)
            await session.flush()
            device.runtime = runtime
        return device, runtime

    async def _ensure_runner(
        self,
        device_id: str,
        *,
        target_status: RuntimeStatus = RuntimeStatus.RUNNING,
    ) -> None:
        lock = self._get_lock(device_id)
        async with lock:
            async with self._session_factory() as session:
                device, runtime = await self._load_device_and_runtime(session, device_id)
                now = utc_now()
                runtime.runtime_status = target_status
                if target_status == RuntimeStatus.RUNNING:
                    if runtime.operating_state == OperatingState.IDLE:
                        if runtime.simulation_profile == "printer_3d" and runtime.step_index == 0:
                            runtime.operating_state = OperatingState.WARMUP
                    runtime.started_at = runtime.started_at or now
                    runtime.paused_at = None
                    runtime.stopped_at = None
                    device.admin_state = AdminState.ACTIVE
                elif target_status == RuntimeStatus.PAUSED:
                    runtime.paused_at = now
                    device.admin_state = AdminState.PAUSED
                await session.commit()

            existing = self._runners.get(device_id)
            if existing is not None and existing.is_alive():
                existing.wake()
                return

            runner = DeviceRuntimeRunner(device_id=device_id, manager=self)
            runner.protocol = self._resolve_device_protocol(device)
            runner.southbound_protocol = self._resolve_southbound_protocol(device)
            self._runners[device_id] = runner
            runner.task = asyncio.create_task(
                self._run_device_loop(runner),
                name=f"ves-device-{device_id}",
            )

    async def start_device(self, device_id: str, *, clear_fault: bool = False) -> None:
        """Start or resume a device simulation idempotently."""
        if clear_fault:
            await self.inject_fault(device_id, active=False)
        async with self._session_factory() as session:
            device, runtime = await self._load_device_and_runtime(session, device_id)
            if runtime.operating_state == OperatingState.IDLE and runtime.simulation_profile == "printer_3d":
                sim = self._build_printer_simulator(device, runtime)
                sim.begin_job()
                runtime.operating_state = sim.operating_state
                runtime.sensor_state_json = sim.to_state_dict()
                await session.commit()
        await self._ensure_runner(device_id, target_status=RuntimeStatus.RUNNING)
        await self._events.publish(
            SimulatorEvent(
                event_type="runtime.device.started",
                source="runtime_manager",
                device_id=device_id,
            )
        )

    async def pause_device(self, device_id: str) -> None:
        """Pause telemetry generation while keeping the protocol session alive."""
        lock = self._get_lock(device_id)
        async with lock:
            async with self._session_factory() as session:
                device, runtime = await self._load_device_and_runtime(session, device_id)
                runtime.runtime_status = RuntimeStatus.PAUSED
                runtime.paused_at = utc_now()
                device.admin_state = AdminState.PAUSED
                session.add(
                    RuntimeLog(
                        level="INFO",
                        module="runtime",
                        gateway_id=device.gateway_id,
                        device_id=device.id,
                        event_type="RUNTIME_PAUSED",
                        message=f"Paused simulation for device '{device.name}'",
                    )
                )
                await session.commit()

            runner = self._runners.get(device_id)
            if runner is not None and runner.is_alive():
                runner.wake()
        await self._events.publish(
            SimulatorEvent(
                event_type="runtime.device.paused",
                source="runtime_manager",
                device_id=device_id,
            )
        )

    async def resume_device(self, device_id: str) -> None:
        """Resume a paused device simulation."""
        await self._ensure_runner(device_id, target_status=RuntimeStatus.RUNNING)
        await self._events.publish(
            SimulatorEvent(
                event_type="runtime.device.resumed",
                source="runtime_manager",
                device_id=device_id,
            )
        )

    async def stop_device(self, device_id: str) -> None:
        """Stop simulation loop and disconnect protocol adapter cleanly."""
        lock = self._get_lock(device_id)
        async with lock:
            runner = self._runners.pop(device_id, None)
            if runner is not None:
                await self._stop_runner_task(runner)

            async with self._session_factory() as session:
                device, runtime = await self._load_device_and_runtime(session, device_id)
                runtime.runtime_status = RuntimeStatus.STOPPED
                runtime.stopped_at = utc_now()
                device.connection_state = ConnectionState.DISCONNECTED
                if device.industrial_profile is not None:
                    device.industrial_profile.machine_connection_state = ConnectionState.DISCONNECTED
                await self._sync_gateway_connection_state(session, device.gateway_id)
                session.add(
                    RuntimeLog(
                        level="INFO",
                        module="runtime",
                        gateway_id=device.gateway_id,
                        device_id=device.id,
                        event_type="RUNTIME_STOPPED",
                        message=f"Stopped simulation for device '{device.name}'",
                    )
                )
                await session.commit()
        await self._events.publish(
            SimulatorEvent(
                event_type="runtime.device.stopped",
                source="runtime_manager",
                device_id=device_id,
            )
        )

    async def restart_device(self, device_id: str) -> None:
        """Restart the in-process simulation runtime without touching the OS or physical hardware."""
        await self.stop_device(device_id)
        async with self._session_factory() as session:
            device, runtime = await self._load_device_and_runtime(session, device_id)
            if runtime.simulation_profile == "printer_3d":
                sim = self._build_printer_simulator(device, runtime)
                sim.reset()
                runtime.operating_state = sim.operating_state
                runtime.step_index = sim.step_index
                runtime.sensor_state_json = sim.to_state_dict()
            else:
                runtime.operating_state = OperatingState.IDLE
                runtime.step_index = 0
                runtime.sensor_state_json = {}
            runtime.last_error = None
            session.add(
                RuntimeLog(
                    level="INFO",
                    module="runtime",
                    gateway_id=device.gateway_id,
                    device_id=device.id,
                    event_type="RUNTIME_RESTARTED",
                    message=f"Restarted in-process simulation for device '{device.name}'",
                )
            )
            await session.commit()
        await self._ensure_runner(device_id, target_status=RuntimeStatus.RUNNING)
        await self._events.publish(
            SimulatorEvent(
                event_type="runtime.device.restarted",
                source="runtime_manager",
                device_id=device_id,
            )
        )

    async def reset_adapter_on_protocol_change(self, device_id: str) -> None:
        """Disconnect existing adapter when protocol or credentials change so next loop reconnects."""
        runner = self._runners.get(device_id)
        if runner is not None:
            if runner.adapter is not None:
                try:
                    await runner.adapter.disconnect()
                except Exception:
                    pass
                runner.adapter = None
            runner.backoff_attempt = 0
            runner.next_reconnect_at = None
            runner.wake()

    async def reset_southbound_on_config_change(self, device_id: str) -> None:
        """Stop existing Modbus server/client so updated host/port/register maps take effect."""
        runner = self._runners.get(device_id)
        if runner is not None:
            if runner.southbound_adapter is not None:
                try:
                    await runner.southbound_adapter.disconnect()
                except Exception:
                    pass
                runner.southbound_adapter = None
            if runner.modbus_server is not None:
                try:
                    await runner.modbus_server.stop()
                except Exception:
                    pass
                runner.modbus_server = None
            runner.southbound_backoff_attempt = 0
            runner.southbound_next_reconnect_at = None
            runner.wake()

    @staticmethod
    async def _wait_for_tcp_ready(host: str, port: int, timeout: float = 2.0) -> None:
        """Wait until a freshly started local Modbus TCP server accepts TCP connections."""
        deadline = asyncio.get_running_loop().time() + max(0.2, timeout)
        while True:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(host, port), timeout=0.25
                )
                writer.close()
                await writer.wait_closed()
                return
            except OSError:
                if asyncio.get_running_loop().time() >= deadline:
                    return
                await asyncio.sleep(0.05)

    def _diagnostic_initial_readings(
        self,
        device: VirtualDevice,
        runtime: SimulationRuntime,
    ) -> dict[str, float]:
        """Compute non-mutating virtual equipment register values for diagnostic polling."""
        if runtime.simulation_profile == "printer_3d":
            sim = self._build_printer_simulator(device, runtime)
            if sim.step_index == 0 and sim.nozzle_temp == 24.0:
                return sim.step()
            return {
                "NOZZLE_TEMP": sim.nozzle_temp,
                "BED_TEMP": sim.bed_temp,
                "POWER": sim.power,
                "PRINT_PROGRESS": sim.print_progress,
            }
        step = max(1, int(runtime.step_index or 1))
        readings: dict[str, float] = {}
        for sensor in device.sensors:
            if not sensor.is_enabled:
                continue
            readings[sensor.sensor_code.upper()] = GenericWaveformGenerator.sample(
                sensor.sensor_code,
                sensor.generator_mode,
                sensor.generator_config_json or {},
                step_index=step,
                seed=runtime.seed,
                previous_value=sensor.last_value,
                calibration_offset=sensor.calibration_offset,
                calibration_scale=sensor.calibration_scale,
            )
        return readings

    async def poll_southbound_once(self, device_id: str) -> SouthboundHealth:
        """Execute an immediate read-only diagnostic Modbus poll without starting continuous telemetry."""
        async with self._get_poll_lock(device_id):
            runner = self._runners.get(device_id)
            if (
                runner is not None
                and runner.southbound_adapter is not None
                and runner.southbound_adapter.is_connected()
            ):
                try:
                    await runner.southbound_adapter.acquire_readings()
                except ModbusAdapterError:
                    pass
                health = await runner.southbound_adapter.southbound_health()
                async with self._session_factory() as session:
                    device, _ = await self._load_device_and_runtime(session, device_id)
                    if device.industrial_profile is not None:
                        self._sync_profile_from_health(device.industrial_profile, health)
                        device.industrial_profile.last_diagnostic_read_at = utc_now()
                        device.industrial_profile.last_diagnostic_status = (
                            "SUCCESS"
                            if health.read_count > 0 and health.error_count == 0
                            else ("PARTIAL" if health.read_count > 0 else "FAILED")
                        )
                        await session.commit()
                return health

            async with self._session_factory() as session:
                device, runtime = await self._load_device_and_runtime(session, device_id)
                profile = device.industrial_profile
                if profile is None:
                    raise RuntimeNotFoundError(
                        f"Industrial Modbus profile not configured for '{device_id}'"
                    )

                specs = self._profile_register_specs(profile)
                cfg = self._build_southbound_config(device, profile)
                runtime_server_running = bool(
                    runner is not None
                    and runner.modbus_server is not None
                    and runner.modbus_server.is_running
                )
                temp_server: VirtualModbusTcpServer | None = None

                if profile.server_enabled and not runtime_server_running:
                    temp_server = VirtualModbusTcpServer(
                        host=profile.host,
                        port=profile.port,
                        unit_id=profile.unit_id,
                        register_specs=specs,
                    )
                    try:
                        await temp_server.start()
                        await self._wait_for_tcp_ready(
                            profile.host,
                            temp_server.bound_port,
                            timeout=min(float(profile.timeout_sec or 3.0), 2.0),
                        )
                        temp_server.update_from_readings(
                            self._diagnostic_initial_readings(device, runtime)
                        )
                        cfg["port"] = temp_server.bound_port
                    except Exception as exc:
                        await temp_server.stop()
                        err_msg = (
                            f"Modbus TCP server bind failed on {profile.host}:{profile.port}: {exc}"
                        )
                        now = utc_now()
                        profile.machine_connection_state = ConnectionState.ERROR
                        profile.error_count = int(profile.error_count or 0) + 1
                        profile.last_error = err_msg
                        profile.last_diagnostic_read_at = now
                        profile.last_diagnostic_status = "FAILED"
                        session.add(
                            RuntimeLog(
                                level="WARNING",
                                module="modbus",
                                gateway_id=device.gateway_id,
                                device_id=device.id,
                                event_type="MODBUS_DIAGNOSTIC_POLL",
                                message=err_msg,
                                details_json={
                                    "acquisition_source": AcquisitionSource.DIAGNOSTIC_ONLY.value,
                                    "host": profile.host,
                                    "port": profile.port,
                                    "status": "FAILED",
                                },
                            )
                        )
                        await session.commit()
                        return SouthboundHealth(
                            protocol=profile.protocol,
                            machine_connection_state=ConnectionState.ERROR,
                            operational=False,
                            read_only=True,
                            host=profile.host,
                            port=profile.port,
                            unit_id=profile.unit_id,
                            read_count=int(profile.read_count or 0),
                            error_count=int(profile.error_count or 0),
                            reconnect_count=int(profile.reconnect_count or 0),
                            last_latency_ms=profile.last_latency_ms,
                            last_read_at=profile.last_read_at,
                            last_error=err_msg,
                        )
                elif runtime_server_running and runner is not None and runner.modbus_server is not None:
                    cfg["port"] = runner.modbus_server.bound_port

                sb = self._southbound_registry.create_adapter(profile.protocol, cfg)
                try:
                    await sb.connect()
                    await sb.acquire_readings()
                except ModbusAdapterError:
                    pass
                finally:
                    health = await sb.southbound_health()
                    await sb.disconnect()
                    if temp_server is not None:
                        await temp_server.stop()

                self._sync_profile_from_health(profile, health, accumulate=True)
                now = utc_now()
                profile.last_diagnostic_read_at = now
                if health.read_count > 0 and health.error_count == 0:
                    diag_status = "SUCCESS"
                elif health.read_count > 0:
                    diag_status = "PARTIAL"
                else:
                    diag_status = "FAILED"
                profile.last_diagnostic_status = diag_status

                # After stopping a temporary diagnostic server (or transient external poll),
                # distinguish the completed diagnostic read from ongoing live connection state.
                if runtime_server_running:
                    profile.machine_connection_state = health.machine_connection_state
                elif diag_status in ("SUCCESS", "PARTIAL"):
                    profile.machine_connection_state = ConnectionState.DISCONNECTED
                else:
                    profile.machine_connection_state = health.machine_connection_state

                session.add(
                    RuntimeLog(
                        level="INFO" if diag_status == "SUCCESS" else "WARNING",
                        module="modbus",
                        gateway_id=device.gateway_id,
                        device_id=device.id,
                        event_type="MODBUS_DIAGNOSTIC_POLL",
                        message=(
                            f"Diagnostic Modbus poll {diag_status} "
                            f"(reads={health.read_count}, errors={health.error_count})"
                        ),
                        details_json={
                            "acquisition_source": AcquisitionSource.DIAGNOSTIC_ONLY.value,
                            "host": cfg["host"],
                            "port": cfg["port"],
                            "status": diag_status,
                            "read_count": health.read_count,
                            "error_count": health.error_count,
                            "latency_ms": health.last_latency_ms,
                        },
                    )
                )
                await session.commit()
                return health

    async def set_sampling_interval(self, device_id: str, interval_sec: float) -> float:
        """Update sampling interval in DB and wake the live runner immediately."""
        if not (1.0 <= interval_sec <= 3600.0):
            raise ValueError("sampling_interval_sec must be between 1 and 3600 seconds")
        async with self._session_factory() as session:
            device, runtime = await self._load_device_and_runtime(session, device_id)
            runtime.sampling_interval_sec = float(interval_sec)
            device.sampling_interval_sec = float(interval_sec)
            for sensor in device.sensors:
                sensor.sampling_interval_sec = float(interval_sec)
            await session.commit()

        runner = self._runners.get(device_id)
        if runner is not None:
            runner.wake()
        return float(interval_sec)

    async def inject_fault(
        self,
        device_id: str,
        *,
        fault_type: str = "THERMAL_RUNAWAY",
        sensor_code: str | None = None,
        override_value: float | None = None,
        message: str | None = None,
        duration_sec: float | None = None,
        active: bool = True,
    ) -> dict[str, Any]:
        """Inject or clear a virtual hardware/sensor fault."""
        async with self._session_factory() as session:
            device, runtime = await self._load_device_and_runtime(session, device_id)
            sim = self._build_printer_simulator(device, runtime)
            sim.inject_fault(
                fault_type=fault_type,
                sensor_code=sensor_code,
                override_value=override_value,
                message=message,
                active=active,
            )
            runtime.operating_state = sim.operating_state
            runtime.sensor_state_json = sim.to_state_dict()

            existing_faults = list(
                (
                    await session.execute(
                        select(FaultProfile).where(
                            FaultProfile.target_type == "virtual_device",
                            FaultProfile.target_id == device.id,
                            FaultProfile.is_active.is_(True),
                        )
                    )
                )
                .scalars()
                .all()
            )
            for fp in existing_faults:
                fp.is_active = False

            if active:
                now = utc_now()
                session.add(
                    FaultProfile(
                        target_type="virtual_device",
                        target_id=device.id,
                        fault_type=fault_type.upper(),
                        parameters_json={
                            "sensor_code": sensor_code,
                            "override_value": override_value,
                            "message": message,
                        },
                        duration_sec=duration_sec,
                        is_active=True,
                        activated_at=now,
                        expires_at=(now + timedelta(seconds=duration_sec)) if duration_sec else None,
                    )
                )
            await session.commit()

        runner = self._runners.get(device_id)
        if runner is not None:
            runner.wake()
        return {
            "operating_state": sim.operating_state.value,
            "fault_active": active,
            "fault_type": fault_type.upper() if active else None,
        }

    async def configure_sensor_profiles(
        self,
        device_id: str,
        sensor_profiles: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        """Update per-sensor simulation parameters in DB and apply to live state."""
        async with self._session_factory() as session:
            device, runtime = await self._load_device_and_runtime(session, device_id)
            config = dict(runtime.config_json or {})
            existing_profiles = dict(config.get("sensor_profiles") or {})
            for raw_code, patch in sensor_profiles.items():
                code = raw_code.upper()
                merged = dict(existing_profiles.get(code, {}))
                merged.update(patch)
                existing_profiles[code] = merged
            config["sensor_profiles"] = existing_profiles
            runtime.config_json = config

            for sensor in device.sensors:
                patch = existing_profiles.get(sensor.sensor_code.upper())
                if patch:
                    gen_cfg = dict(sensor.generator_config_json or {})
                    gen_cfg.update(patch)
                    sensor.generator_config_json = gen_cfg
                    if "enabled" in patch:
                        sensor.is_enabled = bool(patch["enabled"])
                    if "calibration_offset" in patch:
                        sensor.calibration_offset = float(patch["calibration_offset"])
                    if "calibration_scale" in patch:
                        sensor.calibration_scale = float(patch["calibration_scale"])
            await session.commit()

        runner = self._runners.get(device_id)
        if runner is not None:
            runner.wake()
        return existing_profiles

    def wake_device(self, device_id: str) -> None:
        runner = self._runners.get(device_id)
        if runner is not None:
            runner.wake()

    @staticmethod
    def _resolve_device_protocol(device: VirtualDevice) -> ProtocolType:
        meta = device.metadata_json or {}
        raw = meta.get("northbound_protocol")
        if raw:
            try:
                return ProtocolType(str(raw).upper())
            except ValueError:
                pass
        if device.source_protocol in (
            ProtocolType.MQTT,
            ProtocolType.HTTP,
            ProtocolType.WEBSOCKET,
            ProtocolType.COAP,
        ):
            return device.source_protocol
        return ProtocolType.MQTT

    @staticmethod
    def _resolve_southbound_protocol(device: VirtualDevice) -> ProtocolType | None:
        if device.source_protocol == ProtocolType.MODBUS or device.industrial_profile is not None:
            return ProtocolType.MODBUS
        return None

    @classmethod
    def _is_industrial_modbus_device(
        cls,
        device: VirtualDevice,
        runner: DeviceRuntimeRunner | None = None,
    ) -> bool:
        return (
            (runner is not None and runner.southbound_protocol == ProtocolType.MODBUS)
            or cls._resolve_southbound_protocol(device) == ProtocolType.MODBUS
            or device.industrial_profile is not None
        )

    @staticmethod
    def _profile_register_specs(profile: IndustrialDeviceProfile) -> list[ModbusRegisterSpec]:
        raw_maps = [
            {
                "sensor_code": m.sensor_code,
                "function_code": m.function_code,
                "register_address": m.register_address,
                "register_count": m.register_count,
                "data_type": m.data_type,
                "byte_order": m.byte_order,
                "word_order": m.word_order,
                "scale": m.scale,
                "offset": m.offset,
                "unit": m.unit,
                "is_enabled": m.is_enabled,
            }
            for m in (profile.register_mappings or [])
        ]
        return parse_register_specs(raw_maps or None)

    def _build_southbound_config(
        self,
        device: VirtualDevice,
        profile: IndustrialDeviceProfile,
    ) -> dict[str, Any]:
        specs = self._profile_register_specs(profile)
        return {
            "gateway_id": device.gateway_id,
            "device_id": device.cloud_device_id or device.id,
            "host": profile.host,
            "port": profile.port,
            "unit_id": profile.unit_id,
            "timeout_sec": profile.timeout_sec,
            "read_only": True,
            "register_mappings": [s.model_dump() for s in specs],
            "client_factory": self._modbus_client_factory,
        }

    @staticmethod
    def _sync_profile_from_health(
        profile: IndustrialDeviceProfile,
        health: SouthboundHealth,
        *,
        accumulate: bool = False,
    ) -> None:
        profile.machine_connection_state = health.machine_connection_state
        if accumulate:
            profile.read_count = int(profile.read_count or 0) + int(health.read_count or 0)
            profile.error_count = int(profile.error_count or 0) + int(health.error_count or 0)
        else:
            profile.read_count = max(int(profile.read_count or 0), int(health.read_count))
            profile.error_count = max(int(profile.error_count or 0), int(health.error_count))
        profile.reconnect_count = max(int(profile.reconnect_count or 0), int(health.reconnect_count))
        if health.last_latency_ms is not None:
            profile.last_latency_ms = health.last_latency_ms
        if health.last_read_at is not None:
            profile.last_read_at = health.last_read_at
        profile.last_error = health.last_error

        by_code = {m.sensor_code.upper(): m for m in (profile.register_mappings or [])}
        for snap in health.registers:
            mapping = by_code.get(snap.sensor_code.upper())
            if mapping is not None:
                if snap.raw_registers:
                    mapping.last_raw_registers_json = list(snap.raw_registers)
                if snap.decoded_value is not None:
                    mapping.last_decoded_value = snap.decoded_value
                if snap.read_at is not None:
                    mapping.last_read_at = snap.read_at
                mapping.last_error = snap.error

    def _build_printer_simulator(
        self,
        device: VirtualDevice,
        runtime: SimulationRuntime,
    ) -> Printer3DSimulator:
        cfg = runtime.config_json or {}
        profiles: dict[str, dict[str, Any]] = dict(cfg.get("sensor_profiles") or {})
        for sensor in device.sensors:
            code = sensor.sensor_code.upper()
            merged = dict(sensor.generator_config_json or {})
            merged.update(profiles.get(code, {}))
            merged["enabled"] = sensor.is_enabled
            merged["calibration_offset"] = sensor.calibration_offset
            merged["calibration_scale"] = sensor.calibration_scale
            profiles[code] = merged

        auto_cycle = bool(cfg.get("auto_cycle", True))
        return Printer3DSimulator.from_state_dict(
            runtime.sensor_state_json,
            seed=runtime.seed,
            auto_cycle=auto_cycle,
            sensor_profiles=profiles,
            operating_state=runtime.operating_state,
        )

    def _retrieve_device_secret(self, device: VirtualDevice, credential_type: str) -> str | None:
        service = self._security.build_service_name("virtual_device", credential_type)
        secret = self._security.retrieve_secret(service, device.id)
        if secret is None and device.cloud_device_id:
            secret = self._security.retrieve_secret(service, device.cloud_device_id)
        return secret

    def _resolve_ca_cert_path(self, explicit: str | None, cloud_conn: CloudConnection | None) -> str | None:
        if explicit:
            return explicit
        if cloud_conn and cloud_conn.ca_cert_path:
            return cloud_conn.ca_cert_path
        default_ca = self._settings.resolve_path(self._settings.certificates_dir / "localiot-ca.crt")
        return str(default_ca) if default_ca.is_file() else None

    def _build_adapter_config(
        self,
        device: VirtualDevice,
        runtime: SimulationRuntime,
        protocol: ProtocolType,
    ) -> dict[str, Any]:
        meta = device.metadata_json or {}
        rt_cfg = runtime.config_json or {}
        cloud_conn: CloudConnection | None = (
            device.gateway.cloud_connection if device.gateway else None
        )
        cloud_device_id = device.cloud_device_id or device.id

        if protocol == ProtocolType.MQTT:
            mqtt_meta = meta.get("mqtt") if isinstance(meta.get("mqtt"), dict) else {}
            return {
                "broker_host": (
                    mqtt_meta.get("broker_host")
                    or (cloud_conn.mqtt_broker_host if cloud_conn else None)
                    or rt_cfg.get("broker_host")
                ),
                "broker_port": int(
                    mqtt_meta.get("broker_port")
                    or (cloud_conn.mqtt_broker_port if cloud_conn else None)
                    or rt_cfg.get("broker_port")
                    or 8883
                ),
                "verify_tls": bool(
                    mqtt_meta.get("verify_tls", cloud_conn.verify_tls if cloud_conn else self._settings.cloud_verify_tls)
                ),
                "use_tls": bool(mqtt_meta.get("use_tls", True)),
                "ca_cert_path": self._resolve_ca_cert_path(mqtt_meta.get("ca_cert_path"), cloud_conn),
                "username": cloud_device_id,
                "password": self._retrieve_device_secret(device, "mqtt_password"),
                "client_id": f"ves-{cloud_device_id}",
                "include_event_id": bool(rt_cfg.get("include_event_id", False)),
                "connect_timeout_sec": float(rt_cfg.get("connect_timeout_sec", 10.0)),
                "publish_timeout_sec": float(rt_cfg.get("publish_timeout_sec", 5.0)),
                "client_factory": self._mqtt_client_factory,
            }

        if protocol == ProtocolType.HTTP:
            http_meta = meta.get("http") if isinstance(meta.get("http"), dict) else {}
            return {
                "base_url": http_meta.get("base_url") or (cloud_conn.base_url if cloud_conn else None),
                "api_prefix": http_meta.get("api_prefix") or (cloud_conn.api_prefix if cloud_conn else "/api/v1"),
                "device_id": cloud_device_id,
                "api_key": self._retrieve_device_secret(device, "device_api_key"),
                "verify_tls": bool(
                    http_meta.get("verify_tls", cloud_conn.verify_tls if cloud_conn else self._settings.cloud_verify_tls)
                ),
                "allow_insecure_http": bool(http_meta.get("allow_insecure_http", False)),
                "ca_cert_path": self._resolve_ca_cert_path(http_meta.get("ca_cert_path"), cloud_conn),
                "timeout_seconds": float(http_meta.get("timeout_seconds", self._settings.cloud_timeout_seconds)),
                "inline_retries": int(http_meta.get("inline_retries", 1)),
                "include_event_id": bool(rt_cfg.get("include_event_id", False)),
                "http_client_factory": self._http_client_factory,
            }

        if protocol == ProtocolType.WEBSOCKET:
            ws_meta = meta.get("websocket") if isinstance(meta.get("websocket"), dict) else {}
            return {
                "ws_url": ws_meta.get("ws_url"),
                "base_url": ws_meta.get("base_url") or (cloud_conn.base_url if cloud_conn else None),
                "api_prefix": ws_meta.get("api_prefix") or (cloud_conn.api_prefix if cloud_conn else "/api/v1"),
                "ws_path": ws_meta.get("ws_path") or f"/api/v1/telemetry/ws/devices/{cloud_device_id}",
                "ws_auth_mode": ws_meta.get("ws_auth_mode", "ticket"),
                "device_id": cloud_device_id,
                "api_key": self._retrieve_device_secret(device, "device_api_key"),
                "verify_tls": bool(
                    ws_meta.get("verify_tls", cloud_conn.verify_tls if cloud_conn else self._settings.cloud_verify_tls)
                ),
                "allow_insecure_ws": bool(ws_meta.get("allow_insecure_ws", False)),
                "ca_cert_path": self._resolve_ca_cert_path(ws_meta.get("ca_cert_path"), cloud_conn),
                "timeout_seconds": float(ws_meta.get("timeout_seconds", self._settings.cloud_timeout_seconds)),
                "ack_timeout_sec": float(ws_meta.get("ack_timeout_sec", 5.0)),
                "ws_connector": self._ws_connector,
                "http_client_factory": self._http_client_factory,
            }

        if protocol == ProtocolType.COAP:
            coap_meta = meta.get("coap") if isinstance(meta.get("coap"), dict) else {}
            return {
                "base_url": coap_meta.get("base_url") or (cloud_conn.base_url if cloud_conn else None),
                "api_prefix": coap_meta.get("api_prefix") or (cloud_conn.api_prefix if cloud_conn else "/api/v1"),
                "coap_auth_mode": coap_meta.get("coap_auth_mode", "session_aead"),
                "coap_host": coap_meta.get("coap_host") or (cloud_conn.mqtt_broker_host if cloud_conn else None),
                "coap_port": coap_meta.get("coap_port") or 5683,
                "coap_path": coap_meta.get("coap_path", "/telemetry"),
                "device_id": cloud_device_id,
                "api_key": self._retrieve_device_secret(device, "device_api_key"),
                "ca_cert_path": self._resolve_ca_cert_path(coap_meta.get("ca_cert_path"), cloud_conn),
                "verify_tls": bool(coap_meta.get("verify_tls", True)),
                "allow_insecure_http": bool(coap_meta.get("allow_insecure_http", False)),
                "timeout_seconds": float(coap_meta.get("timeout_seconds", 5.0)),
                "max_retransmissions": int(coap_meta.get("max_retransmissions", 2)),
                "exchange_fn": self._coap_exchange_fn,
                "http_client_factory": self._http_client_factory,
            }

        return {}

    @staticmethod
    async def _sync_gateway_connection_state(session: AsyncSession, gateway_id: str) -> None:
        gateway = await session.get(VirtualGateway, gateway_id)
        if gateway is None:
            return
        devices = list(
            (
                await session.execute(
                    select(VirtualDevice).where(VirtualDevice.gateway_id == gateway_id)
                )
            )
            .scalars()
            .all()
        )
        if any(d.connection_state == ConnectionState.CONNECTED for d in devices):
            gateway.connection_state = ConnectionState.CONNECTED
        elif any(d.connection_state == ConnectionState.OFFLINE_BUFFERING for d in devices):
            gateway.connection_state = ConnectionState.OFFLINE_BUFFERING
        else:
            gateway.connection_state = ConnectionState.DISCONNECTED

    async def _ensure_southbound_connected(
        self,
        runner: DeviceRuntimeRunner,
        session: AsyncSession,
        device: VirtualDevice,
        runtime: SimulationRuntime,
    ) -> None:
        sb_proto = self._resolve_southbound_protocol(device)
        runner.southbound_protocol = sb_proto
        if sb_proto is None or device.industrial_profile is None:
            if runner.southbound_adapter is not None:
                await runner.southbound_adapter.disconnect()
                runner.southbound_adapter = None
            if runner.modbus_server is not None:
                await runner.modbus_server.stop()
                runner.modbus_server = None
            return

        profile = device.industrial_profile
        specs = self._profile_register_specs(profile)

        # Manage optional virtual Modbus TCP server attached to the 3D printer simulation
        if profile.server_enabled:
            if runner.modbus_server is None or not runner.modbus_server.is_running:
                runner.modbus_server = VirtualModbusTcpServer(
                    host=profile.host,
                    port=profile.port,
                    unit_id=profile.unit_id,
                    register_specs=specs,
                )
                try:
                    await runner.modbus_server.start()
                    if runtime.simulation_profile == "printer_3d":
                        sim = self._build_printer_simulator(device, runtime)
                        runner.modbus_server.update_from_readings(
                            {
                                "NOZZLE_TEMP": sim.nozzle_temp,
                                "BED_TEMP": sim.bed_temp,
                                "POWER": sim.power,
                                "PRINT_PROGRESS": sim.print_progress,
                            }
                        )
                except Exception as exc:
                    profile.machine_connection_state = ConnectionState.ERROR
                    profile.last_error = f"Failed to start virtual Modbus TCP server: {exc}"
                    runner.modbus_server = None
                    return
        elif runner.modbus_server is not None:
            await runner.modbus_server.stop()
            runner.modbus_server = None

        if runner.southbound_adapter is not None and runner.southbound_adapter.is_connected():
            return

        if profile.machine_connection_state == ConnectionState.CONNECTED:
            profile.machine_connection_state = ConnectionState.UNREACHABLE

        if runner.southbound_next_reconnect_at is not None and utc_now() < runner.southbound_next_reconnect_at:
            return

        if runner.southbound_adapter is None:
            cfg = self._build_southbound_config(device, profile)
            if runner.modbus_server is not None and runner.modbus_server.is_running:
                cfg["port"] = runner.modbus_server.bound_port
            sb_adapter = self._southbound_registry.create_adapter(sb_proto, cfg)
            runner.southbound_adapter = sb_adapter
        else:
            sb_adapter = runner.southbound_adapter
            sb_adapter.config.update(self._build_southbound_config(device, profile))
            if runner.modbus_server is not None and runner.modbus_server.is_running:
                sb_adapter.config["port"] = runner.modbus_server.bound_port
        profile.machine_connection_state = ConnectionState.CONNECTING
        await session.flush()

        try:
            await sb_adapter.connect()
            runner.southbound_backoff_attempt = 0
            runner.southbound_next_reconnect_at = None
            sb_health = await sb_adapter.southbound_health()
            self._sync_profile_from_health(profile, sb_health)
            profile.machine_connection_state = ConnectionState.CONNECTED
            profile.last_error = None
        except ModbusAdapterError as exc:
            runner.southbound_backoff_attempt += 1
            delay = min(
                self._settings.mqtt_reconnect_max_delay_sec,
                self._settings.mqtt_reconnect_min_delay_sec
                * (2 ** min(runner.southbound_backoff_attempt - 1, 10)),
            )
            runner.southbound_next_reconnect_at = utc_now() + timedelta(seconds=delay)
            profile.machine_connection_state = ConnectionState.UNREACHABLE
            profile.error_count += 1
            profile.last_error = str(exc)

    async def _handle_inbound_command(
        self,
        runner: DeviceRuntimeRunner,
        envelope: CloudCommandEnvelope,
    ) -> None:
        async def _execute(cmd: CloudCommandEnvelope) -> dict[str, Any]:
            name = cmd.command_name.upper()
            if name == "START_SIMULATION":
                await self.start_device(
                    runner.device_id,
                    clear_fault=bool(cmd.parameters.get("clear_fault", False)),
                )
                return {"runtime_status": RuntimeStatus.RUNNING.value}
            if name == "PAUSE_SIMULATION":
                await self.pause_device(runner.device_id)
                return {"runtime_status": RuntimeStatus.PAUSED.value}
            if name == "RESTART_SIMULATION":
                await self.restart_device(runner.device_id)
                return {"runtime_status": RuntimeStatus.RUNNING.value, "restarted": True}
            if name == "SET_SAMPLING_INTERVAL":
                interval = await self.set_sampling_interval(
                    runner.device_id,
                    float(cmd.parameters["sampling_interval_sec"]),
                )
                return {"sampling_interval_sec": interval}
            if name == "INJECT_FAULT":
                return await self.inject_fault(
                    runner.device_id,
                    fault_type=str(cmd.parameters.get("fault_type", "THERMAL_RUNAWAY")),
                    sensor_code=cmd.parameters.get("sensor_code"),
                    override_value=cmd.parameters.get("override_value"),
                    message=cmd.parameters.get("message"),
                    duration_sec=cmd.parameters.get("duration_sec"),
                    active=bool(cmd.parameters.get("active", True)),
                )
            if name == "CONFIGURE_SENSOR_PROFILES":
                updated = await self.configure_sensor_profiles(
                    runner.device_id,
                    cmd.parameters["sensor_profiles"],
                )
                return {"sensor_profiles": list(updated.keys())}
            raise ValueError(f"Unsupported command: {name}")

        async with self._get_command_lock(runner.device_id):
            async with self._session_factory() as session:
                device = await session.get(VirtualDevice, runner.device_id)
                if device is None:
                    return
                await self._commands.process_command(
                    session,
                    device,
                    envelope,
                    executor=_execute,
                    adapter=runner.adapter,
                )

    def _schedule_backoff(self, runner: DeviceRuntimeRunner) -> None:
        runner.backoff_attempt += 1
        delay = min(
            self._settings.mqtt_reconnect_max_delay_sec,
            self._settings.mqtt_reconnect_min_delay_sec * (2 ** min(runner.backoff_attempt - 1, 10)),
        )
        runner.next_reconnect_at = utc_now() + timedelta(seconds=delay)

    async def _ensure_adapter_connected(
        self,
        runner: DeviceRuntimeRunner,
        session: AsyncSession,
        device: VirtualDevice,
        runtime: SimulationRuntime,
    ) -> None:
        protocol = self._resolve_device_protocol(device)
        if runner.protocol != protocol and runner.adapter is not None:
            await runner.adapter.disconnect()
            runner.adapter = None
            runner.backoff_attempt = 0
            runner.next_reconnect_at = None
        runner.protocol = protocol

        if runner.adapter is not None and runner.adapter.is_connected():
            return

        if device.connection_state == ConnectionState.CONNECTED:
            if runner.adapter is not None and runner.adapter.auth_failed:
                device.connection_state = ConnectionState.AUTH_FAILED
            else:
                device.connection_state = ConnectionState.OFFLINE_BUFFERING
            await self._sync_gateway_connection_state(session, device.gateway_id)

        if runner.next_reconnect_at is not None and utc_now() < runner.next_reconnect_at:
            return

        if not self._registry.has_adapter(protocol, ProtocolDirection.NORTHBOUND):
            device.connection_state = ConnectionState.ERROR
            runtime.last_error = f"No northbound adapter implemented for protocol {protocol.value}"
            self._schedule_backoff(runner)
            await self._sync_gateway_connection_state(session, device.gateway_id)
            return

        cfg = self._build_adapter_config(device, runtime, protocol)
        if protocol == ProtocolType.MQTT and (not cfg.get("broker_host") or not cfg.get("password")):
            reason = (
                "MQTT broker_host not configured"
                if not cfg.get("broker_host")
                else "MQTT device password not provisioned"
            )
            device.connection_state = (
                ConnectionState.AUTH_FAILED if not cfg.get("password") else ConnectionState.OFFLINE_BUFFERING
            )
            runtime.last_error = reason
            self._schedule_backoff(runner)
            await self._sync_gateway_connection_state(session, device.gateway_id)
            return

        if runner.adapter is not None:
            await runner.adapter.disconnect()

        adapter = self._registry.create_adapter(protocol, ProtocolDirection.NORTHBOUND, cfg)
        adapter.on_disconnect_notify(lambda _reason: runner.wake())
        runner.adapter = adapter
        device.connection_state = ConnectionState.CONNECTING
        await session.flush()

        cloud_device_id = device.cloud_device_id or device.id
        now_mono = asyncio.get_running_loop().time()
        try:
            await adapter.connect()
            if ProtocolCapability.COMMAND_RECEIVE in adapter.capabilities():
                await adapter.subscribe_commands(
                    [cloud_device_id],
                    lambda env: self._handle_inbound_command(runner, env),
                )
            runner.backoff_attempt = 0
            runner.next_reconnect_at = None
            device.connection_state = ConnectionState.CONNECTED
            device.last_seen_at = utc_now()
            runtime.last_error = None
            await self._sync_gateway_connection_state(session, device.gateway_id)
            await self._send_heartbeat(runner, session, device, runtime)
            runner.last_heartbeat_monotonic = now_mono
        except (MqttAuthError, HttpAuthError, WebSocketAuthError, CoapAuthError, CoapSecurityError) as exc:
            self._schedule_backoff(runner)
            device.connection_state = ConnectionState.AUTH_FAILED
            runtime.last_error = str(exc)
            await self._sync_gateway_connection_state(session, device.gateway_id)
        except (MqttAdapterError, HttpAdapterError, WebSocketAdapterError, CoapAdapterError, FileNotFoundError) as exc:
            self._schedule_backoff(runner)
            device.connection_state = ConnectionState.OFFLINE_BUFFERING
            runtime.last_error = str(exc)
            await self._sync_gateway_connection_state(session, device.gateway_id)

    async def _send_heartbeat(
        self,
        runner: DeviceRuntimeRunner,
        session: AsyncSession,
        device: VirtualDevice,
        runtime: SimulationRuntime,
    ) -> None:
        if runner.adapter is None or not runner.adapter.is_connected():
            return
        cloud_device_id = device.cloud_device_id or device.id
        metrics = await self._outbox.get_metrics(session, device.id)
        now = utc_now()
        payload = {
            "device_id": cloud_device_id,
            "status": "ONLINE",
            "online": True,
            "protocol": runner.protocol.value,
            "adapter_state": device.connection_state.value,
            "runtime_status": runtime.runtime_status.value,
            "operating_state": runtime.operating_state.value,
            "sampling_interval_sec": runtime.sampling_interval_sec,
            "queue_depth": metrics.queue_depth,
            "offline_queue_depth": metrics.queue_depth,
            "retransmissions": runner.adapter.retransmission_count,
            "error_count": runtime.failed_count,
            "messages_sent": runtime.published_count,
            "last_error": runtime.last_error,
            "timestamp": now.isoformat().replace("+00:00", "Z"),
        }
        ok = await runner.adapter.send_heartbeat(cloud_device_id, payload)
        if ok:
            runtime.last_heartbeat_at = now
            device.last_seen_at = now
        elif runner.adapter.auth_failed:
            device.connection_state = ConnectionState.AUTH_FAILED
            runtime.last_error = runner.adapter._last_error
            self._schedule_backoff(runner)
            await self._sync_gateway_connection_state(session, device.gateway_id)

    async def _drain_outbox(
        self,
        runner: DeviceRuntimeRunner,
        session: AsyncSession,
        device: VirtualDevice,
        runtime: SimulationRuntime,
    ) -> None:
        if runner.adapter is None or not runner.adapter.is_connected():
            return
        cloud_device_id = device.cloud_device_id or device.id
        is_industrial_modbus = self._is_industrial_modbus_device(device, runner)
        remaining_dispatch_budget = 50
        seen_event_ids: set[str] = set()
        while remaining_dispatch_budget > 0 and runner.adapter.is_connected():
            batch = await self._outbox.pending_batch(
                session, device.id, limit=remaining_dispatch_budget
            )
            if not batch:
                break
            quarantined_any = False
            stop_loop = False
            for row in batch:
                if row.event_id in seen_event_ids:
                    continue
                seen_event_ids.add(row.event_id)
                if not runner.adapter.is_connected():
                    stop_loop = True
                    break
                if is_industrial_modbus:
                    is_valid, reason = validate_modbus_provenance(row)
                    if not is_valid:
                        await self._outbox.quarantine_row(
                            session,
                            row,
                            f"Dispatch-time provenance guard blocked flush: {reason}",
                        )
                        quarantined_any = True
                        continue
                remaining_dispatch_budget -= 1
                wire_payload = {**dict(row.payload_json or {}), "event_id": row.event_id}
                res = await runner.adapter.publish_raw_telemetry(cloud_device_id, wire_payload)
                runner.last_ack_state = res.delivery_state.value
                if res.stream_id:
                    runner.last_stream_id = res.stream_id
                runner.last_duplicate = res.duplicate
                runner.downstream_persisted = res.downstream_persisted
                if res.accepted and res.protocol_ack:
                    await self._outbox.mark_delivered(session, row, runtime)
                elif res.auth_error:
                    # Recoverable authentication/session failure: retain row in outbox without discarding
                    device.connection_state = ConnectionState.AUTH_FAILED
                    runtime.last_error = res.error
                    self._schedule_backoff(runner)
                    await self._sync_gateway_connection_state(session, device.gateway_id)
                    stop_loop = True
                    break
                elif res.permanent_error:
                    await self._outbox.mark_permanent_failure(
                        session, row, runtime, res.error or "Permanent delivery rejection"
                    )
                else:
                    await self._outbox.mark_retry_failed(
                        row,
                        runtime,
                        res.error or "Delivery failed",
                        backoff_sec=self._settings.mqtt_reconnect_min_delay_sec,
                        count_retry=runner.adapter.is_connected(),
                    )
                    if not runner.adapter.is_connected():
                        device.connection_state = ConnectionState.OFFLINE_BUFFERING
                        await self._sync_gateway_connection_state(session, device.gateway_id)
                        stop_loop = True
                        break
            await session.flush()
            if stop_loop or not quarantined_any:
                break

    async def _sample_and_dispatch(
        self,
        runner: DeviceRuntimeRunner,
        session: AsyncSession,
        device: VirtualDevice,
        runtime: SimulationRuntime,
    ) -> None:
        now = utc_now()
        cloud_device_id = device.cloud_device_id or device.id
        verify_downstream = bool((runtime.config_json or {}).get("verify_downstream", False))

        active_fault = (
            await session.execute(
                select(FaultProfile).where(
                    FaultProfile.target_type == "virtual_device",
                    FaultProfile.target_id == device.id,
                    FaultProfile.is_active.is_(True),
                )
            )
        ).scalar_one_or_none()
        if active_fault and active_fault.expires_at is not None:
            exp = (
                active_fault.expires_at
                if active_fault.expires_at.tzinfo
                else active_fault.expires_at.replace(tzinfo=timezone.utc)
            )
            if exp <= now:
                active_fault.is_active = False
                if runtime.simulation_profile == "printer_3d":
                    sim = self._build_printer_simulator(device, runtime)
                    sim.inject_fault(active=False)
                    runtime.operating_state = sim.operating_state
                    runtime.sensor_state_json = sim.to_state_dict()

        sensor_by_code: dict[str, VirtualSensor] = {
            s.sensor_code.upper(): s for s in device.sensors
        }
        readings: dict[str, float] = {}

        if runtime.simulation_profile == "printer_3d":
            sim = self._build_printer_simulator(device, runtime)
            readings = sim.step()
            runtime.operating_state = sim.operating_state
            runtime.step_index = sim.step_index
            runtime.sensor_state_json = sim.to_state_dict()
        else:
            runtime.step_index += 1
            for sensor in device.sensors:
                if not sensor.is_enabled:
                    continue
                readings[sensor.sensor_code.upper()] = GenericWaveformGenerator.sample(
                    sensor.sensor_code,
                    sensor.generator_mode,
                    sensor.generator_config_json or {},
                    step_index=runtime.step_index,
                    seed=runtime.seed,
                    previous_value=sensor.last_value,
                    calibration_offset=sensor.calibration_offset,
                    calibration_scale=sensor.calibration_scale,
                )

        runtime.last_sample_at = now

        # If a southbound Modbus TCP adapter is configured, update the virtual Modbus server
        # register store (when enabled) and acquire the authoritative readings via Modbus FC03/FC04.
        # Gateway-managed industrial devices MUST NEVER emit direct simulator readings as Modbus telemetry.
        is_industrial_modbus = self._is_industrial_modbus_device(device, runner)
        acquisition_source = AcquisitionSource.SIMULATOR_DIRECT
        acquisition_protocol = "SIMULATOR"

        if is_industrial_modbus:
            acquisition_source = AcquisitionSource.MODBUS_TCP
            acquisition_protocol = "MODBUS"
            profile = device.industrial_profile
            if profile is None:
                readings = {}
            else:
                if runner.modbus_server is not None and runner.modbus_server.is_running:
                    runner.modbus_server.update_from_readings(readings)

                if runner.southbound_adapter is not None and runner.southbound_adapter.is_connected():
                    try:
                        sb_events = await runner.southbound_adapter.acquire_readings()
                        readings = {
                            evt.sensor_code.upper(): evt.value
                            for evt in sb_events
                            if evt.acquisition_source == AcquisitionSource.MODBUS_TCP
                            and math.isfinite(evt.value)
                        }
                        sb_health = await runner.southbound_adapter.southbound_health()
                        self._sync_profile_from_health(profile, sb_health)
                    except ModbusConnectionError as exc:
                        sb_health = await runner.southbound_adapter.southbound_health()
                        self._sync_profile_from_health(profile, sb_health)
                        profile.machine_connection_state = ConnectionState.UNREACHABLE
                        profile.last_error = str(exc)
                        readings = {}
                else:
                    profile.machine_connection_state = ConnectionState.UNREACHABLE
                    readings = {}

        for code, value in readings.items():
            if not math.isfinite(value):
                continue
            if is_industrial_modbus and (
                acquisition_source != AcquisitionSource.MODBUS_TCP
                or acquisition_protocol != ProtocolType.MODBUS.value
            ):
                continue
            sensor = sensor_by_code.get(code)
            if sensor is not None and not sensor.is_enabled:
                continue
            runtime.sequence_counter += 1
            runtime.generated_count += 1
            unit = sensor.unit if sensor is not None else ""
            if sensor is not None:
                sensor.last_value = value
                sensor.last_sampled_at = now

            event = UnifiedTelemetryEvent(
                gateway_id=device.gateway_id,
                device_id=cloud_device_id,
                sensor_code=code,
                value=value,
                unit=unit,
                timestamp=now,
                source_protocol=runner.protocol,
                acquisition_source=acquisition_source,
                acquisition_protocol=acquisition_protocol,
                sequence=runtime.sequence_counter,
            )

            delivered = False
            permanent_failure = False
            auth_failure = False
            publish_error: str | None = None
            if runner.adapter is not None and runner.adapter.is_connected():
                result = await runner.adapter.send_telemetry(event)
                runner.last_ack_state = result.delivery_state.value
                if result.stream_id:
                    runner.last_stream_id = result.stream_id
                runner.last_duplicate = result.duplicate
                runner.downstream_persisted = result.downstream_persisted
                if result.accepted and result.protocol_ack:
                    runtime.published_count += 1
                    device.last_seen_at = now
                    delivered = True
                    if (
                        verify_downstream
                        and ProtocolCapability.DOWNSTREAM_VERIFY in runner.adapter.capabilities()
                    ):
                        iso_ts = now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
                        if await runner.adapter.verify_downstream_telemetry(cloud_device_id, code, iso_ts):
                            runner.last_ack_state = DeliveryState.VERIFIED.value
                            runner.downstream_persisted = True
                else:
                    publish_error = result.error
                    auth_failure = result.auth_error or runner.adapter.auth_failed
                    permanent_failure = result.permanent_error and not auth_failure
                    if auth_failure:
                        device.connection_state = ConnectionState.AUTH_FAILED
                        runtime.last_error = result.error
                        await self._sync_gateway_connection_state(session, device.gateway_id)

            if not delivered:
                local_event = event.model_copy(update={"device_id": device.id})
                if permanent_failure:
                    row = await self._outbox.enqueue(
                        session,
                        runtime,
                        local_event,
                        sensor_id=sensor.id if sensor is not None else None,
                        last_error=publish_error,
                    )
                    await self._outbox.mark_permanent_failure(
                        session, row, runtime, publish_error or "Rejected by cloud server"
                    )
                else:
                    runner.last_ack_state = DeliveryState.BUFFERED.value
                    if not auth_failure and device.connection_state == ConnectionState.CONNECTED:
                        device.connection_state = ConnectionState.OFFLINE_BUFFERING
                        await self._sync_gateway_connection_state(session, device.gateway_id)
                    await self._outbox.enqueue(
                        session,
                        runtime,
                        local_event,
                        sensor_id=sensor.id if sensor is not None else None,
                        last_error=publish_error,
                    )

        await self._events.publish(
            SimulatorEvent(
                event_type="runtime.telemetry.sampled",
                source="runtime_manager",
                gateway_id=device.gateway_id,
                device_id=device.id,
                payload={
                    "protocol": runner.protocol.value,
                    "operating_state": runtime.operating_state.value,
                    "readings": readings,
                },
            )
        )

    async def _run_device_loop(self, runner: DeviceRuntimeRunner) -> None:
        loop = asyncio.get_running_loop()
        runner.last_sample_monotonic = None
        runner.last_heartbeat_monotonic = None

        while not runner.stop_event.is_set():
            runner.wake_event.clear()
            sampling_interval = self._settings.default_sampling_interval_sec
            heartbeat_interval = self._settings.default_heartbeat_interval_sec

            try:
                async with self._session_factory() as session:
                    device, runtime = await self._load_device_and_runtime(session, runner.device_id)
                    sampling_interval = max(1.0, float(runtime.sampling_interval_sec))
                    if device.industrial_profile is not None:
                        sampling_interval = max(1.0, float(device.industrial_profile.poll_interval_sec))
                    heartbeat_interval = max(5.0, float(runtime.heartbeat_interval_sec))

                    if runtime.runtime_status == RuntimeStatus.STOPPED:
                        break

                    await self._ensure_southbound_connected(runner, session, device, runtime)
                    await self._ensure_adapter_connected(runner, session, device, runtime)
                    await self._drain_outbox(runner, session, device, runtime)

                    now_mono = loop.time()
                    if (
                        runner.adapter is not None
                        and runner.adapter.is_connected()
                        and (
                            runner.last_heartbeat_monotonic is None
                            or (now_mono - runner.last_heartbeat_monotonic) >= heartbeat_interval
                        )
                    ):
                        await self._send_heartbeat(runner, session, device, runtime)
                        runner.last_heartbeat_monotonic = now_mono

                    if runtime.runtime_status == RuntimeStatus.RUNNING:
                        if (
                            runner.last_sample_monotonic is None
                            or (now_mono - runner.last_sample_monotonic) >= sampling_interval
                        ):
                            await self._sample_and_dispatch(runner, session, device, runtime)
                            runner.last_sample_monotonic = now_mono

                    await session.commit()
            except asyncio.CancelledError:
                raise
            except RuntimeNotFoundError:
                break
            except Exception as exc:
                logger.exception("Runner loop error for device %s: %s", runner.device_id, exc)

            now_mono = loop.time()
            sleep_for = sampling_interval
            if runner.next_reconnect_at is not None:
                rem = (runner.next_reconnect_at - utc_now()).total_seconds()
                sleep_for = min(sleep_for, max(0.05, rem))
            if runner.southbound_next_reconnect_at is not None:
                rem_sb = (runner.southbound_next_reconnect_at - utc_now()).total_seconds()
                sleep_for = min(sleep_for, max(0.05, rem_sb))
            if runner.next_reconnect_at is None and runner.southbound_next_reconnect_at is None:
                sample_rem = (
                    0.05
                    if runner.last_sample_monotonic is None
                    else max(0.05, sampling_interval - (now_mono - runner.last_sample_monotonic))
                )
                hb_rem = (
                    0.05
                    if runner.last_heartbeat_monotonic is None
                    else max(0.05, heartbeat_interval - (now_mono - runner.last_heartbeat_monotonic))
                )
                sleep_for = min(sample_rem, hb_rem)

            try:
                await asyncio.wait_for(runner.wake_event.wait(), timeout=sleep_for)
            except asyncio.TimeoutError:
                pass
            except asyncio.CancelledError:
                break

        if runner.southbound_adapter is not None:
            try:
                await runner.southbound_adapter.disconnect()
            except Exception:
                pass
            runner.southbound_adapter = None
        if runner.modbus_server is not None:
            try:
                await runner.modbus_server.stop()
            except Exception:
                pass
            runner.modbus_server = None
        if runner.adapter is not None:
            try:
                await runner.adapter.disconnect()
            except Exception:
                pass
            runner.adapter = None
