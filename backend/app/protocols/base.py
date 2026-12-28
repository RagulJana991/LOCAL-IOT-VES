"""Common protocol adapter interfaces and unified telemetry/command contracts."""

from __future__ import annotations

import enum
import uuid
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from pydantic import BaseModel, Field

from app.database.models.base import (
    AcquisitionSource,
    CommandStatus,
    DeliveryState,
    ProtocolDirection,
    ProtocolType,
)


class ProtocolCapability(str, enum.Enum):
    """Capabilities advertised by a protocol adapter."""

    TELEMETRY_PUBLISH = "TELEMETRY_PUBLISH"
    TELEMETRY_ACQUIRE = "TELEMETRY_ACQUIRE"
    COMMAND_RECEIVE = "COMMAND_RECEIVE"
    COMMAND_RESPONSE = "COMMAND_RESPONSE"
    HEALTH_CHECK = "HEALTH_CHECK"
    HEARTBEAT = "HEARTBEAT"
    TLS_SUPPORT = "TLS_SUPPORT"
    SUBSCRIPTION = "SUBSCRIPTION"
    DOWNSTREAM_VERIFY = "DOWNSTREAM_VERIFY"


class AdapterStatus(str, enum.Enum):
    """Runtime status of a protocol adapter instance."""

    DISCONNECTED = "DISCONNECTED"
    CONNECTING = "CONNECTING"
    CONNECTED = "CONNECTED"
    ERROR = "ERROR"
    STOPPED = "STOPPED"


class UnifiedTelemetryEvent(BaseModel):
    """Internal protocol-agnostic telemetry reading model (Section 10)."""

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    gateway_id: str
    device_id: str
    sensor_code: str
    value: float
    unit: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    quality: str = "GOOD"
    source_protocol: ProtocolType
    acquisition_source: AcquisitionSource = AcquisitionSource.SIMULATOR_DIRECT
    acquisition_protocol: str | None = None
    sequence: int = 0

    def to_cloud_payload(self) -> dict[str, Any]:
        """Convert internal event into LocalIoTCloud ingestion payload format."""
        iso_ts = self.timestamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        return {
            "sensor": self.sensor_code,
            "value": self.value,
            "timestamp": iso_ts,
        }

    def mqtt_telemetry_topic(self) -> str:
        """Return standardized LocalIoTCloud MQTT telemetry topic."""
        return f"localiot/v1/devices/{self.device_id}/telemetry"

    def mqtt_status_topic(self) -> str:
        """Return standardized LocalIoTCloud MQTT status topic."""
        return f"localiot/v1/devices/{self.device_id}/status"


class CloudCommandEnvelope(BaseModel):
    """Inbound cloud-to-device command envelope (Section 11)."""

    command_id: str
    device_id: str
    command_name: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    issued_at: datetime | None = None
    expires_at: datetime | None = None


class CommandAckResult(BaseModel):
    """Standardized command acknowledgement/execution response (Section 11)."""

    command_id: str
    device_id: str
    status: CommandStatus
    message: str = ""
    details: dict[str, Any] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def mqtt_response_topic(self) -> str:
        """Return standardized LocalIoTCloud MQTT command response topic."""
        return f"localiot/v1/devices/{self.device_id}/responses"


class PublishResult(BaseModel):
    """Transport attempt outcome distinguishing protocol ack from cloud verification."""

    accepted: bool
    delivery_state: DeliveryState
    protocol_ack: bool = False
    http_status: int | None = None
    permanent_error: bool = False
    auth_error: bool = False
    event_id: str | None = None
    stream_id: str | None = None
    enqueued: bool = False
    downstream_persisted: bool = False
    duplicate: bool = False
    error: str | None = None


class AdapterHealth(BaseModel):
    """Snapshot of adapter connectivity and throughput counters."""

    protocol: ProtocolType
    direction: ProtocolDirection
    status: AdapterStatus
    operational: bool = False
    connected_at: datetime | None = None
    last_error: str | None = None
    tx_count: int = 0
    rx_count: int = 0
    retransmission_count: int = 0
    latency_ms: float | None = None


CommandCallback = Callable[[CloudCommandEnvelope], Awaitable[None]]


class BaseProtocolAdapter(ABC):
    """Abstract base class implemented by all northbound and southbound protocol adapters."""

    protocol: ProtocolType
    direction: ProtocolDirection

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config: dict[str, Any] = config or {}
        self._status: AdapterStatus = AdapterStatus.DISCONNECTED
        self._connected_at: datetime | None = None
        self._last_error: str | None = None
        self._tx_count: int = 0
        self._rx_count: int = 0
        self._retransmission_count: int = 0
        self._auth_failed: bool = False
        self._operational: bool = False
        self._disconnect_callbacks: list[Callable[[str | None], None]] = []

    @property
    def auth_failed(self) -> bool:
        return self._auth_failed

    @property
    def retransmission_count(self) -> int:
        return self._retransmission_count

    def is_connected(self) -> bool:
        return self._status == AdapterStatus.CONNECTED

    def on_disconnect_notify(self, callback: Callable[[str | None], None]) -> None:
        """Register a listener invoked when the transport session disconnects."""
        if callback not in self._disconnect_callbacks:
            self._disconnect_callbacks.append(callback)

    def _notify_disconnect(self, reason: str | None = None) -> None:
        for cb in self._disconnect_callbacks:
            try:
                cb(reason)
            except Exception:
                pass

    @abstractmethod
    def capabilities(self) -> frozenset[ProtocolCapability]:
        """Return the set of capabilities supported by this adapter."""

    @abstractmethod
    async def connect(self) -> None:
        """Establish transport session or start local protocol server."""

    @abstractmethod
    async def disconnect(self) -> None:
        """Gracefully close transport session or stop local protocol server."""

    async def check_readiness(self) -> tuple[bool, str]:
        """Report whether the adapter is ready and operational."""
        return self._operational, (self._last_error or "Ready" if self._operational else "Not verified end-to-end")

    async def health_check(self) -> AdapterHealth:
        """Return current adapter health snapshot."""
        return AdapterHealth(
            protocol=self.protocol,
            direction=self.direction,
            status=self._status,
            operational=self._operational,
            connected_at=self._connected_at,
            last_error=self._last_error,
            tx_count=self._tx_count,
            rx_count=self._rx_count,
            retransmission_count=self._retransmission_count,
        )

    async def send_telemetry(self, event: UnifiedTelemetryEvent) -> PublishResult:
        """Publish a unified telemetry event northbound (for uplink adapters)."""
        raise NotImplementedError(
            f"{self.__class__.__name__} does not support northbound telemetry publishing"
        )

    async def publish_raw_telemetry(
        self,
        device_id: str,
        payload: dict[str, Any],
    ) -> PublishResult:
        """Publish an already-formatted buffered telemetry payload preserving original timestamp."""
        raise NotImplementedError(
            f"{self.__class__.__name__} does not support raw buffered telemetry publishing"
        )

    async def send_heartbeat(self, device_id: str, payload: dict[str, Any]) -> bool:
        """Transmit a heartbeat/status message if supported by the protocol."""
        return False

    async def verify_downstream_telemetry(
        self,
        device_id: str,
        sensor_code: str,
        timestamp_iso: str,
    ) -> bool:
        """Verify whether an accepted telemetry event has landed in downstream storage."""
        return False

    async def acquire_readings(self) -> list[UnifiedTelemetryEvent]:
        """Poll or read measurements from a southbound hardware/protocol source."""
        raise NotImplementedError(
            f"{self.__class__.__name__} does not support southbound reading acquisition"
        )

    async def subscribe_commands(
        self,
        device_ids: list[str],
        callback: CommandCallback,
    ) -> None:
        """Subscribe to inbound commands for the specified device UUIDs."""
        raise NotImplementedError(
            f"{self.__class__.__name__} does not support command subscription"
        )

    async def send_command_response(self, result: CommandAckResult) -> None:
        """Transmit command acknowledgement/result back to LocalIoTCloud."""
        raise NotImplementedError(
            f"{self.__class__.__name__} does not support command response transmission"
        )
