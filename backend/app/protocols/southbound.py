"""Dedicated southbound industrial acquisition adapter interface and registry."""

from __future__ import annotations

from abc import abstractmethod
from datetime import datetime
from typing import Any, Callable

from pydantic import BaseModel, Field

from app.database.models.base import ConnectionState, ProtocolDirection, ProtocolType
from app.protocols.base import (
    AdapterHealth,
    BaseProtocolAdapter,
    ProtocolCapability,
    UnifiedTelemetryEvent,
)
from app.protocols.registry import ProtocolDescriptor


class SouthboundReadingSnapshot(BaseModel):
    """Latest raw and decoded measurement captured by a southbound adapter."""

    sensor_code: str
    function_code: int
    register_address: int
    register_count: int = 1
    data_type: str = "int16"
    raw_registers: list[int] = Field(default_factory=list)
    decoded_value: float | None = None
    unit: str = ""
    read_at: datetime | None = None
    error: str | None = None


class SouthboundHealth(BaseModel):
    """Machine-side connectivity and transaction telemetry separate from cloud uplink."""

    protocol: ProtocolType
    machine_connection_state: ConnectionState
    operational: bool = False
    read_only: bool = True
    host: str = ""
    port: int = 0
    unit_id: int = 1
    read_count: int = 0
    error_count: int = 0
    reconnect_count: int = 0
    last_latency_ms: float | None = None
    last_read_at: datetime | None = None
    last_error: str | None = None
    registers: list[SouthboundReadingSnapshot] = Field(default_factory=list)


class BaseSouthboundAdapter(BaseProtocolAdapter):
    """Abstract base for southbound industrial fieldbus/register acquisition adapters."""

    direction = ProtocolDirection.SOUTHBOUND

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        super().__init__(config)
        self._machine_state: ConnectionState = ConnectionState.DISCONNECTED
        self._read_count: int = 0
        self._error_count: int = 0
        self._reconnect_count: int = 0
        self._last_latency_ms: float | None = None
        self._last_read_at: datetime | None = None
        self._last_snapshots: dict[str, SouthboundReadingSnapshot] = {}

    @property
    def machine_connection_state(self) -> ConnectionState:
        return self._machine_state

    @property
    def read_count(self) -> int:
        return self._read_count

    @property
    def error_count(self) -> int:
        return self._error_count

    @property
    def reconnect_count(self) -> int:
        return self._reconnect_count

    @abstractmethod
    async def acquire_readings(self) -> list[UnifiedTelemetryEvent]:
        """Poll the southbound machine/bus and return decoded telemetry events."""

    async def poll_snapshots(self) -> list[SouthboundReadingSnapshot]:
        """Return the latest per-register/point raw and decoded snapshots."""
        return list(self._last_snapshots.values())

    async def southbound_health(self) -> SouthboundHealth:
        """Return machine-side health independent of northbound cloud connectivity."""
        return SouthboundHealth(
            protocol=self.protocol,
            machine_connection_state=self._machine_state,
            operational=self._operational,
            read_only=bool(self.config.get("read_only", True)),
            host=str(self.config.get("host") or ""),
            port=int(self.config.get("port") or 0),
            unit_id=int(self.config.get("unit_id") or 1),
            read_count=self._read_count,
            error_count=self._error_count,
            reconnect_count=self._reconnect_count,
            last_latency_ms=self._last_latency_ms,
            last_read_at=self._last_read_at,
            last_error=self._last_error,
            registers=list(self._last_snapshots.values()),
        )

    async def health_check(self) -> AdapterHealth:
        base = await super().health_check()
        base.latency_ms = self._last_latency_ms
        return base


SouthboundAdapterFactory = Callable[[dict[str, Any]], BaseSouthboundAdapter]


class SouthboundProtocolRegistry:
    """Dedicated registry for southbound industrial acquisition adapters (Modbus, OPC UA, etc.)."""

    def __init__(self) -> None:
        self._descriptors: dict[ProtocolType, ProtocolDescriptor] = {}
        self._factories: dict[ProtocolType, SouthboundAdapterFactory] = {}

    def register_descriptor(self, descriptor: ProtocolDescriptor) -> None:
        self._descriptors[descriptor.protocol] = descriptor

    def register_adapter(
        self,
        protocol: ProtocolType,
        factory: SouthboundAdapterFactory,
        *,
        operational: bool = False,
        readiness_message: str = "",
    ) -> None:
        self._factories[protocol] = factory
        if protocol in self._descriptors:
            self._descriptors[protocol].implemented = True
            self._descriptors[protocol].operational = operational
            if readiness_message:
                self._descriptors[protocol].readiness_message = readiness_message

    def set_operational(
        self,
        protocol: ProtocolType,
        operational: bool,
        readiness_message: str = "",
    ) -> None:
        if protocol in self._descriptors:
            self._descriptors[protocol].operational = operational
            if readiness_message:
                self._descriptors[protocol].readiness_message = readiness_message

    def has_adapter(self, protocol: ProtocolType) -> bool:
        return protocol in self._factories

    def create_adapter(
        self,
        protocol: ProtocolType,
        config: dict[str, Any] | None = None,
    ) -> BaseSouthboundAdapter:
        factory = self._factories.get(protocol)
        if factory is None:
            raise KeyError(f"No southbound adapter registered for protocol={protocol.value}")
        return factory(config or {})

    def list_protocols(self) -> list[ProtocolDescriptor]:
        return sorted(self._descriptors.values(), key=lambda d: d.protocol.value)

    def get_descriptor(self, protocol: ProtocolType) -> ProtocolDescriptor | None:
        return self._descriptors.get(protocol)


def create_southbound_registry() -> SouthboundProtocolRegistry:
    """Create the dedicated southbound registry (decoupled from northbound cloud transports)."""
    from app.protocols.modbus.client import ModbusTcpClientAdapter

    registry = SouthboundProtocolRegistry()
    registry.register_descriptor(
        ProtocolDescriptor(
            protocol=ProtocolType.MODBUS,
            purpose="Industrial register acquisition (Modbus TCP FC03/FC04 read-only)",
            library="pymodbus",
            priority="P1",
            directions=[ProtocolDirection.SOUTHBOUND],
            cloud_native_support=True,
        )
    )
    registry.register_adapter(
        ProtocolType.MODBUS,
        lambda cfg: ModbusTcpClientAdapter(cfg),
        operational=True,
        readiness_message="Operational (pymodbus 3.8.6 FC03/FC04 read-only TCP + MQTT TLS delivery verified)",
    )
    return registry
