"""Gateway-side read-only Modbus TCP client adapter (FC03 / FC04)."""

from __future__ import annotations

from datetime import datetime, timezone
import logging
import math
import struct
import time
from typing import Any, Callable

from pymodbus.client import AsyncModbusTcpClient
from pymodbus.exceptions import ModbusException

from app.database.models.base import AcquisitionSource, ConnectionState, ProtocolType
from app.protocols.base import (
    AdapterStatus,
    ProtocolCapability,
    UnifiedTelemetryEvent,
)
from app.protocols.modbus.codec import (
    ModbusRegisterSpec,
    decode_register_value,
    parse_register_specs,
)
from app.protocols.southbound import BaseSouthboundAdapter, SouthboundReadingSnapshot


logger = logging.getLogger(__name__)

ModbusClientFactory = Callable[[str, int, float], Any]


class ModbusAdapterError(Exception):
    """Base error raised by ModbusTcpClientAdapter."""


class ModbusConnectionError(ModbusAdapterError):
    """Raised when the Modbus TCP slave/server is unreachable."""


def _default_modbus_client_factory(host: str, port: int, timeout: float) -> AsyncModbusTcpClient:
    return AsyncModbusTcpClient(
        host=host,
        port=port,
        timeout=timeout,
        retries=1,
        reconnect_delay=0.1,
        reconnect_delay_max=5.0,
    )


class ModbusTcpClientAdapter(BaseSouthboundAdapter):
    """Read-only southbound Modbus TCP client polling FC03 holding and FC04 input registers."""

    protocol = ProtocolType.MODBUS

    def __init__(
        self,
        config: dict[str, Any] | None = None,
        *,
        client_factory: ModbusClientFactory | None = None,
    ) -> None:
        super().__init__(config)
        self._operational = True
        self._client_factory: ModbusClientFactory = (
            client_factory
            or self.config.get("client_factory")
            or _default_modbus_client_factory
        )
        self._client: Any | None = None
        self._has_connected_once: bool = False
        self._register_specs: list[ModbusRegisterSpec] = parse_register_specs(
            self.config.get("register_mappings")
        )

    def capabilities(self) -> frozenset[ProtocolCapability]:
        return frozenset(
            {
                ProtocolCapability.TELEMETRY_ACQUIRE,
                ProtocolCapability.HEALTH_CHECK,
            }
        )

    def update_register_mappings(self, raw_items: list[dict[str, Any]]) -> None:
        self._register_specs = parse_register_specs(raw_items)

    def _host(self) -> str:
        return str(self.config.get("host") or "127.0.0.1").strip()

    def _port(self) -> int:
        return int(self.config.get("port") or 1502)

    def _unit_id(self) -> int:
        return int(self.config.get("unit_id") or 1)

    def _timeout(self) -> float:
        return max(0.2, min(30.0, float(self.config.get("timeout_sec") or 3.0)))

    def is_connected(self) -> bool:
        return (
            self._client is not None
            and bool(getattr(self._client, "connected", False))
            and self._status == AdapterStatus.CONNECTED
        )

    async def connect(self) -> None:
        host = self._host()
        port = self._port()
        timeout = self._timeout()

        if self._client is not None:
            await self.disconnect()

        self._status = AdapterStatus.CONNECTING
        self._machine_state = ConnectionState.CONNECTING
        client = self._client_factory(host, port, timeout)
        self._client = client

        try:
            ok = await client.connect()
            if not ok or not getattr(client, "connected", False):
                raise ModbusConnectionError(f"Modbus TCP endpoint {host}:{port} refused connection")
            if self._has_connected_once:
                self._reconnect_count += 1
            self._has_connected_once = True
            self._status = AdapterStatus.CONNECTED
            self._machine_state = ConnectionState.CONNECTED
            self._connected_at = datetime.now(timezone.utc)
            self._last_error = None
        except Exception as exc:
            self._status = AdapterStatus.ERROR
            self._machine_state = ConnectionState.UNREACHABLE
            self._last_error = str(exc)
            self._error_count += 1
            await self.disconnect(preserve_state=True)
            if isinstance(exc, ModbusAdapterError):
                raise
            raise ModbusConnectionError(f"Failed to connect to Modbus TCP {host}:{port}: {exc}") from exc

    async def disconnect(self, *, preserve_state: bool = False) -> None:
        if not preserve_state:
            self._status = AdapterStatus.STOPPED
            self._machine_state = ConnectionState.DISCONNECTED
        client = self._client
        self._client = None
        if client is not None:
            try:
                client.close()
            except Exception:
                pass

    async def acquire_readings(self) -> list[UnifiedTelemetryEvent]:
        """Poll configured FC03/FC04 registers and decode scaled telemetry events."""
        if not self.is_connected() or self._client is None:
            self._machine_state = ConnectionState.UNREACHABLE
            self._status = AdapterStatus.DISCONNECTED
            raise ModbusConnectionError("Modbus TCP client is not connected")

        gateway_id = str(self.config.get("gateway_id") or "local-gateway")
        device_id = str(self.config.get("device_id") or "local-device")
        unit_id = self._unit_id()
        events: list[UnifiedTelemetryEvent] = []
        started = time.perf_counter()
        any_transport_error = False
        app_errors: list[str] = []
        enabled_specs = [s for s in self._register_specs if s.is_enabled]

        for spec in enabled_specs:
            if spec.function_code not in (3, 4):
                raise ModbusAdapterError(
                    f"Write/unsupported Modbus function code {spec.function_code} blocked (read-only)"
                )
            try:
                if spec.function_code == 3:
                    resp = await self._client.read_holding_registers(
                        spec.register_address,
                        count=spec.register_count,
                        slave=unit_id,
                    )
                else:
                    resp = await self._client.read_input_registers(
                        spec.register_address,
                        count=spec.register_count,
                        slave=unit_id,
                    )
            except (OSError, ModbusException, TimeoutError) as exc:
                any_transport_error = True
                self._error_count += 1
                self._last_error = f"Modbus TCP transport error on {spec.sensor_code}: {exc}"
                self._last_snapshots[spec.sensor_code] = SouthboundReadingSnapshot(
                    sensor_code=spec.sensor_code,
                    function_code=spec.function_code,
                    register_address=spec.register_address,
                    register_count=spec.register_count,
                    data_type=spec.data_type,
                    unit=spec.unit,
                    error=self._last_error,
                )
                break

            if resp is None or resp.isError():
                exc_code = getattr(resp, "exception_code", None)
                if exc_code is None:
                    # No Modbus exception code -> link/socket dropped or timed out
                    any_transport_error = True
                    self._error_count += 1
                    self._last_error = f"Modbus TCP link error on {spec.sensor_code}: {resp}"
                    self._last_snapshots[spec.sensor_code] = SouthboundReadingSnapshot(
                        sensor_code=spec.sensor_code,
                        function_code=spec.function_code,
                        register_address=spec.register_address,
                        register_count=spec.register_count,
                        data_type=spec.data_type,
                        unit=spec.unit,
                        error=self._last_error,
                    )
                    break

                # Genuine Modbus slave exception (e.g., 0x02 IllegalDataAddress)
                err_msg = f"Modbus exception code {exc_code} on FC{spec.function_code:02d} addr {spec.register_address}"
                self._error_count += 1
                app_errors.append(err_msg)
                self._last_snapshots[spec.sensor_code] = SouthboundReadingSnapshot(
                    sensor_code=spec.sensor_code,
                    function_code=spec.function_code,
                    register_address=spec.register_address,
                    register_count=spec.register_count,
                    data_type=spec.data_type,
                    unit=spec.unit,
                    error=err_msg,
                )
                continue

            raw_regs = [int(r) for r in list(resp.registers)]
            try:
                decoded = decode_register_value(raw_regs, spec)
                if not math.isfinite(decoded):
                    raise ValueError(f"Decoded non-finite value ({decoded}) for {spec.sensor_code}")
            except (ValueError, struct.error) as exc:
                err_msg = f"Invalid register decode on {spec.sensor_code}: {exc}"
                self._error_count += 1
                app_errors.append(err_msg)
                self._last_snapshots[spec.sensor_code] = SouthboundReadingSnapshot(
                    sensor_code=spec.sensor_code,
                    function_code=spec.function_code,
                    register_address=spec.register_address,
                    register_count=spec.register_count,
                    data_type=spec.data_type,
                    raw_registers=raw_regs,
                    unit=spec.unit,
                    error=err_msg,
                )
                continue

            now = datetime.now(timezone.utc)
            self._read_count += 1
            self._rx_count += 1
            self._last_read_at = now
            self._last_snapshots[spec.sensor_code] = SouthboundReadingSnapshot(
                sensor_code=spec.sensor_code,
                function_code=spec.function_code,
                register_address=spec.register_address,
                register_count=spec.register_count,
                data_type=spec.data_type,
                raw_registers=raw_regs,
                decoded_value=decoded,
                unit=spec.unit,
                read_at=now,
                error=None,
            )
            events.append(
                UnifiedTelemetryEvent(
                    gateway_id=gateway_id,
                    device_id=device_id,
                    sensor_code=spec.sensor_code,
                    value=decoded,
                    unit=spec.unit,
                    timestamp=now,
                    source_protocol=ProtocolType.MODBUS,
                    acquisition_source=AcquisitionSource.MODBUS_TCP,
                    acquisition_protocol="MODBUS",
                )
            )

        self._last_latency_ms = round((time.perf_counter() - started) * 1000.0, 2)

        if any_transport_error or not getattr(self._client, "connected", False):
            self._status = AdapterStatus.DISCONNECTED
            self._machine_state = ConnectionState.UNREACHABLE
            await self.disconnect(preserve_state=True)
            raise ModbusConnectionError(self._last_error or "Modbus TCP connection lost")

        if app_errors:
            self._last_error = "; ".join(app_errors)
            self._machine_state = (
                ConnectionState.ERROR if not events else ConnectionState.CONNECTED
            )
        else:
            self._last_error = None
            self._machine_state = ConnectionState.CONNECTED

        return events
