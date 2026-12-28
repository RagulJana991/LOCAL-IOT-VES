"""Protocol adapter registry decoupling core simulation from protocol implementations."""

from __future__ import annotations

from typing import Any, Callable

from pydantic import BaseModel

from app.database.models.base import ProtocolDirection, ProtocolType
from app.protocols.base import BaseProtocolAdapter
from app.protocols.coap.adapter import CoapProtocolAdapter
from app.protocols.http.adapter import HttpProtocolAdapter
from app.protocols.mqtt.adapter import MqttProtocolAdapter
from app.protocols.websocket.adapter import WebSocketProtocolAdapter


AdapterFactory = Callable[[dict[str, Any]], BaseProtocolAdapter]


class ProtocolDescriptor(BaseModel):
    """Catalog metadata describing a supported or planned protocol."""

    protocol: ProtocolType
    purpose: str
    library: str
    priority: str
    directions: list[ProtocolDirection]
    cloud_native_support: bool
    is_mock: bool = False
    implemented: bool = False
    operational: bool = False
    readiness_message: str = ""


class ProtocolRegistry:
    """Registry mapping (ProtocolType, ProtocolDirection) pairs to adapter factories."""

    def __init__(self) -> None:
        self._descriptors: dict[ProtocolType, ProtocolDescriptor] = {}
        self._factories: dict[tuple[ProtocolType, ProtocolDirection], AdapterFactory] = {}

    def register_descriptor(self, descriptor: ProtocolDescriptor) -> None:
        """Register or update protocol catalog metadata."""
        self._descriptors[descriptor.protocol] = descriptor

    def register_adapter(
        self,
        protocol: ProtocolType,
        direction: ProtocolDirection,
        factory: AdapterFactory,
        *,
        operational: bool = False,
        readiness_message: str = "",
    ) -> None:
        """Register a concrete adapter factory for a protocol and direction."""
        self._factories[(protocol, direction)] = factory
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
        """Update operational readiness state after live end-to-end verification."""
        if protocol in self._descriptors:
            self._descriptors[protocol].operational = operational
            if readiness_message:
                self._descriptors[protocol].readiness_message = readiness_message

    def get_descriptor(self, protocol: ProtocolType) -> ProtocolDescriptor | None:
        return self._descriptors.get(protocol)

    def create_adapter(
        self,
        protocol: ProtocolType,
        direction: ProtocolDirection,
        config: dict[str, Any] | None = None,
    ) -> BaseProtocolAdapter:
        """Instantiate an adapter for the given protocol and direction."""
        factory = self._factories.get((protocol, direction))
        if factory is None:
            raise KeyError(
                f"No adapter registered for protocol={protocol.value}, direction={direction.value}"
            )
        return factory(config or {})

    def has_adapter(self, protocol: ProtocolType, direction: ProtocolDirection) -> bool:
        """Check whether an adapter factory is registered."""
        return (protocol, direction) in self._factories

    def list_protocols(self) -> list[ProtocolDescriptor]:
        """Return all known protocol descriptors in priority order."""
        priority_rank = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}
        return sorted(
            self._descriptors.values(),
            key=lambda item: (priority_rank.get(item.priority, 99), item.protocol.value),
        )


def create_default_registry() -> ProtocolRegistry:
    """Build a ProtocolRegistry populated with the Section 3 protocol plan."""
    registry = ProtocolRegistry()
    catalog = [
        ProtocolDescriptor(
            protocol=ProtocolType.MQTT,
            purpose="Direct telemetry and commands",
            library="paho-mqtt",
            priority="P0",
            directions=[ProtocolDirection.NORTHBOUND, ProtocolDirection.SOUTHBOUND],
            cloud_native_support=True,
        ),
        ProtocolDescriptor(
            protocol=ProtocolType.HTTP,
            purpose="REST telemetry ingestion",
            library="httpx",
            priority="P0",
            directions=[ProtocolDirection.NORTHBOUND, ProtocolDirection.SOUTHBOUND],
            cloud_native_support=True,
        ),
        ProtocolDescriptor(
            protocol=ProtocolType.WEBSOCKET,
            purpose="Live telemetry verification",
            library="websockets",
            priority="P1",
            directions=[ProtocolDirection.NORTHBOUND],
            cloud_native_support=True,
        ),
        ProtocolDescriptor(
            protocol=ProtocolType.MODBUS,
            purpose="Industrial register acquisition",
            library="pymodbus",
            priority="P1",
            directions=[ProtocolDirection.SOUTHBOUND],
            cloud_native_support=True,
        ),
        ProtocolDescriptor(
            protocol=ProtocolType.OPC_UA,
            purpose="Industrial data acquisition",
            library="asyncua",
            priority="P1",
            directions=[ProtocolDirection.SOUTHBOUND],
            cloud_native_support=True,
        ),
        ProtocolDescriptor(
            protocol=ProtocolType.COAP,
            purpose="Lightweight IoT communication",
            library="aiocoap",
            priority="P2",
            directions=[ProtocolDirection.NORTHBOUND, ProtocolDirection.SOUTHBOUND],
            cloud_native_support=True,
        ),
        ProtocolDescriptor(
            protocol=ProtocolType.MODBUS_RTU,
            purpose="Serial device communication",
            library="pymodbus, pyserial",
            priority="P2",
            directions=[ProtocolDirection.SOUTHBOUND],
            cloud_native_support=False,
        ),
        ProtocolDescriptor(
            protocol=ProtocolType.TCP_UDP,
            purpose="Custom device communication",
            library="socket",
            priority="P2",
            directions=[ProtocolDirection.SOUTHBOUND],
            cloud_native_support=False,
        ),
        ProtocolDescriptor(
            protocol=ProtocolType.BLE,
            purpose="Bluetooth device simulation",
            library="Mock adapter",
            priority="P3",
            directions=[ProtocolDirection.SOUTHBOUND],
            cloud_native_support=False,
            is_mock=True,
        ),
        ProtocolDescriptor(
            protocol=ProtocolType.CAN,
            purpose="Automotive communication",
            library="python-can",
            priority="P3",
            directions=[ProtocolDirection.SOUTHBOUND],
            cloud_native_support=False,
        ),
        ProtocolDescriptor(
            protocol=ProtocolType.ZIGBEE,
            purpose="Wireless sensor network simulation",
            library="Mock adapter",
            priority="P3",
            directions=[ProtocolDirection.SOUTHBOUND],
            cloud_native_support=False,
            is_mock=True,
        ),
    ]
    for descriptor in catalog:
        registry.register_descriptor(descriptor)
    registry.register_adapter(
        ProtocolType.MQTT,
        ProtocolDirection.NORTHBOUND,
        lambda cfg: MqttProtocolAdapter(cfg),
        operational=True,
        readiness_message="Operational (Paho MQTT 2.1 TLS + QoS 1)",
    )
    registry.register_adapter(
        ProtocolType.HTTP,
        ProtocolDirection.NORTHBOUND,
        lambda cfg: HttpProtocolAdapter(cfg),
        operational=True,
        readiness_message="Operational (HTTPS X-Device-Key /telemetry + /heartbeat verified E2E)",
    )
    registry.register_adapter(
        ProtocolType.WEBSOCKET,
        ProtocolDirection.NORTHBOUND,
        lambda cfg: WebSocketProtocolAdapter(cfg),
        operational=True,
        readiness_message="Operational (WSS /api/v1/telemetry/ws/devices/{device_id} via ws-ticket verified E2E)",
    )
    registry.register_adapter(
        ProtocolType.COAP,
        ProtocolDirection.NORTHBOUND,
        lambda cfg: CoapProtocolAdapter(cfg),
        operational=True,
        readiness_message="Operational (CoAP UDP 5683 + HTTPS /coap-session AES-256-GCM/HMAC verified E2E)",
    )
    from app.protocols.modbus.client import ModbusTcpClientAdapter

    registry.register_adapter(
        ProtocolType.MODBUS,
        ProtocolDirection.SOUTHBOUND,
        lambda cfg: ModbusTcpClientAdapter(cfg),
        operational=True,
        readiness_message="Operational (pymodbus 3.8.6 FC03/FC04 read-only TCP + MQTT TLS delivery verified)",
    )
    return registry
