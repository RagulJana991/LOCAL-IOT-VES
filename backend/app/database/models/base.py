"""SQLAlchemy declarative base, mixins, and domain lifecycle enumerations."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import DateTime, MetaData, String
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    """Return canonical UUID4 string."""
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    """Base ORM class with deterministic SQLite/Alembic constraint naming."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class UUIDPrimaryKeyMixin:
    """UUID string primary key mixin."""

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)


class TimestampMixin:
    """Created/updated UTC timestamps mixin."""

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )


class ProvisioningState(str, enum.Enum):
    """Cloud registration lifecycle state."""

    UNPROVISIONED = "UNPROVISIONED"
    PROVISIONING = "PROVISIONING"
    PROVISIONED = "PROVISIONED"
    FAILED = "FAILED"


class AdminState(str, enum.Enum):
    """Local administrative lifecycle state."""

    ACTIVE = "ACTIVE"
    DISABLED = "DISABLED"
    PAUSED = "PAUSED"
    MAINTENANCE = "MAINTENANCE"


class ConnectionState(str, enum.Enum):
    """Runtime transport and cloud connectivity state."""

    DISCONNECTED = "DISCONNECTED"
    CONNECTING = "CONNECTING"
    CONNECTED = "CONNECTED"
    OFFLINE_BUFFERING = "OFFLINE_BUFFERING"
    AUTH_REQUIRED = "AUTH_REQUIRED"
    AUTH_FAILED = "AUTH_FAILED"
    UNREACHABLE = "UNREACHABLE"
    RETRIES_EXHAUSTED = "RETRIES_EXHAUSTED"
    ERROR = "ERROR"


class GatewayType(str, enum.Enum):
    """Reference virtual gateway hardware/runtime types."""

    MQTT = "MQTT"
    HTTP = "HTTP"
    MODBUS = "MODBUS"
    OPC_UA = "OPC_UA"
    COAP = "COAP"
    UNIVERSAL = "UNIVERSAL"


class ProtocolType(str, enum.Enum):
    """Supported northbound and southbound protocols."""

    MQTT = "MQTT"
    HTTP = "HTTP"
    WEBSOCKET = "WEBSOCKET"
    MODBUS = "MODBUS"
    OPC_UA = "OPC_UA"
    COAP = "COAP"
    MODBUS_RTU = "MODBUS_RTU"
    TCP_UDP = "TCP_UDP"
    BLE = "BLE"
    CAN = "CAN"
    ZIGBEE = "ZIGBEE"


class ProtocolDirection(str, enum.Enum):
    """Adapter communication direction relative to a gateway."""

    NORTHBOUND = "NORTHBOUND"
    SOUTHBOUND = "SOUTHBOUND"


class DeliveryState(str, enum.Enum):
    """Store-and-forward outbox delivery states (Section 16)."""

    GENERATED = "GENERATED"
    BUFFERED = "BUFFERED"
    SENT = "SENT"
    ACCEPTED = "ACCEPTED"
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"


class CommandStatus(str, enum.Enum):
    """Cloud-to-device command execution states (Section 11)."""

    RECEIVED = "RECEIVED"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    EXECUTED = "EXECUTED"
    FAILED = "FAILED"
    EXPIRED = "EXPIRED"
    DUPLICATE = "DUPLICATE"


class ProvisioningStatus(str, enum.Enum):
    """Resumable provisioning job statuses."""

    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    PARTIAL = "PARTIAL"


class RuntimeStatus(str, enum.Enum):
    """Simulation execution lifecycle status independent of network connectivity."""

    STOPPED = "STOPPED"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    ERROR = "ERROR"


class OperatingState(str, enum.Enum):
    """Virtual hardware operating state machine."""

    IDLE = "IDLE"
    WARMUP = "WARMUP"
    PRINTING = "PRINTING"
    COOLING = "COOLING"
    FAULT = "FAULT"


class AcquisitionSource(str, enum.Enum):
    """Telemetry acquisition provenance independent of northbound transport."""

    SIMULATOR_DIRECT = "SIMULATOR_DIRECT"
    MODBUS_TCP = "MODBUS_TCP"
    DIAGNOSTIC_ONLY = "DIAGNOSTIC_ONLY"
