"""Virtual gateway, device, hardware component, sensor, actuator, protocol, and template ORM models."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, Enum, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.models.base import (
    AdminState,
    Base,
    ConnectionState,
    GatewayType,
    OperatingState,
    ProtocolDirection,
    ProtocolType,
    ProvisioningState,
    RuntimeStatus,
    TimestampMixin,
    UUIDPrimaryKeyMixin,
)


class HardwareTemplate(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Reusable hardware definition (`hardware_templates`)."""

    __tablename__ = "hardware_templates"

    code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    version: Mapped[str] = mapped_column(String(32), default="1.0.0", nullable=False)
    template_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    is_builtin: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class VirtualGateway(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Virtual edge gateway instance (`virtual_gateways`)."""

    __tablename__ = "virtual_gateways"

    cloud_connection_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("cloud_connections.id", ondelete="SET NULL"), nullable=True, index=True
    )
    cloud_gateway_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    gateway_type: Mapped[GatewayType] = mapped_column(
        Enum(GatewayType), default=GatewayType.MQTT, nullable=False
    )
    northbound_protocol: Mapped[ProtocolType] = mapped_column(
        Enum(ProtocolType), default=ProtocolType.MQTT, nullable=False
    )
    southbound_protocols_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    admin_state: Mapped[AdminState] = mapped_column(
        Enum(AdminState), default=AdminState.ACTIVE, nullable=False
    )
    connection_state: Mapped[ConnectionState] = mapped_column(
        Enum(ConnectionState), default=ConnectionState.DISCONNECTED, nullable=False
    )
    provisioning_state: Mapped[ProvisioningState] = mapped_column(
        Enum(ProvisioningState), default=ProvisioningState.UNPROVISIONED, nullable=False
    )
    bind_host: Mapped[str] = mapped_column(String(128), default="127.0.0.1", nullable=False)
    listen_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    config_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    cloud_connection = relationship("CloudConnection", back_populates="gateways")
    devices: Mapped[list["VirtualDevice"]] = relationship(
        "VirtualDevice", back_populates="gateway", cascade="all, delete-orphan"
    )
    protocol_profiles: Mapped[list["ProtocolProfile"]] = relationship(
        "ProtocolProfile", back_populates="gateway", cascade="all, delete-orphan"
    )


class VirtualDevice(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Virtual edge device or PLC under a gateway (`virtual_devices`)."""

    __tablename__ = "virtual_devices"

    gateway_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("virtual_gateways.id", ondelete="CASCADE"), nullable=False, index=True
    )
    cloud_device_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    hardware_template_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("hardware_templates.id", ondelete="SET NULL"), nullable=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    device_type: Mapped[str] = mapped_column(String(64), default="esp32", nullable=False)
    source_protocol: Mapped[ProtocolType] = mapped_column(
        Enum(ProtocolType), default=ProtocolType.MQTT, nullable=False
    )
    admin_state: Mapped[AdminState] = mapped_column(
        Enum(AdminState), default=AdminState.ACTIVE, nullable=False
    )
    connection_state: Mapped[ConnectionState] = mapped_column(
        Enum(ConnectionState), default=ConnectionState.DISCONNECTED, nullable=False
    )
    provisioning_state: Mapped[ProvisioningState] = mapped_column(
        Enum(ProvisioningState), default=ProvisioningState.UNPROVISIONED, nullable=False
    )
    sampling_interval_sec: Mapped[float] = mapped_column(Float, default=5.0, nullable=False)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    gateway: Mapped["VirtualGateway"] = relationship("VirtualGateway", back_populates="devices")
    components: Mapped[list["HardwareComponent"]] = relationship(
        "HardwareComponent", back_populates="device", cascade="all, delete-orphan"
    )
    sensors: Mapped[list["VirtualSensor"]] = relationship(
        "VirtualSensor", back_populates="device", cascade="all, delete-orphan"
    )
    actuators: Mapped[list["VirtualActuator"]] = relationship(
        "VirtualActuator", back_populates="device", cascade="all, delete-orphan"
    )
    runtime: Mapped["SimulationRuntime | None"] = relationship(
        "SimulationRuntime",
        back_populates="device",
        uselist=False,
        cascade="all, delete-orphan",
    )
    industrial_profile: Mapped["IndustrialDeviceProfile | None"] = relationship(
        "IndustrialDeviceProfile",
        back_populates="device",
        uselist=False,
        cascade="all, delete-orphan",
    )


class HardwareComponent(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Virtual buses, pins, registers, and hardware subcomponents (`hardware_components`)."""

    __tablename__ = "hardware_components"

    device_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("virtual_devices.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    component_type: Mapped[str] = mapped_column(String(64), nullable=False)
    bus_type: Mapped[str] = mapped_column(String(32), nullable=False)
    bus_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    pin_config_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    state_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    device: Mapped["VirtualDevice"] = relationship("VirtualDevice", back_populates="components")


class VirtualSensor(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Configurable virtual sensor and cloud mapping (`virtual_sensors`)."""

    __tablename__ = "virtual_sensors"

    device_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("virtual_devices.id", ondelete="CASCADE"), nullable=False, index=True
    )
    component_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("hardware_components.id", ondelete="SET NULL"), nullable=True
    )
    cloud_sensor_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    sensor_code: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    unit: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    source_protocol: Mapped[ProtocolType] = mapped_column(
        Enum(ProtocolType), default=ProtocolType.MQTT, nullable=False
    )
    generator_mode: Mapped[str] = mapped_column(String(32), default="sinusoidal", nullable=False)
    generator_config_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    sampling_interval_sec: Mapped[float | None] = mapped_column(Float, nullable=True)
    calibration_offset: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    calibration_scale: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_value: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_sampled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    device: Mapped["VirtualDevice"] = relationship("VirtualDevice", back_populates="sensors")


class VirtualActuator(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Virtual actuator state and allowlisted commands (`virtual_actuators`)."""

    __tablename__ = "virtual_actuators"

    device_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("virtual_devices.id", ondelete="CASCADE"), nullable=False, index=True
    )
    component_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("hardware_components.id", ondelete="SET NULL"), nullable=True
    )
    actuator_code: Mapped[str] = mapped_column(String(64), nullable=False)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    actuator_type: Mapped[str] = mapped_column(String(64), nullable=False)
    current_state_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    target_state_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    allowed_commands_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    last_command_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    device: Mapped["VirtualDevice"] = relationship("VirtualDevice", back_populates="actuators")


class ProtocolProfile(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Protocol-specific connection/listener configuration (`protocol_profiles`)."""

    __tablename__ = "protocol_profiles"

    gateway_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("virtual_gateways.id", ondelete="CASCADE"), nullable=False, index=True
    )
    protocol: Mapped[ProtocolType] = mapped_column(Enum(ProtocolType), nullable=False)
    direction: Mapped[ProtocolDirection] = mapped_column(Enum(ProtocolDirection), nullable=False)
    host: Mapped[str] = mapped_column(String(255), default="127.0.0.1", nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    tls_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    settings_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    gateway: Mapped["VirtualGateway"] = relationship(
        "VirtualGateway", back_populates="protocol_profiles"
    )


class SimulationRuntime(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Persistent virtual device simulation configuration and state (`simulation_runtimes`)."""

    __tablename__ = "simulation_runtimes"

    device_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("virtual_devices.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
        index=True,
    )
    runtime_status: Mapped[RuntimeStatus] = mapped_column(
        Enum(RuntimeStatus), default=RuntimeStatus.STOPPED, nullable=False, index=True
    )
    operating_state: Mapped[OperatingState] = mapped_column(
        Enum(OperatingState), default=OperatingState.IDLE, nullable=False
    )
    simulation_profile: Mapped[str] = mapped_column(
        String(64), default="printer_3d", nullable=False
    )
    sampling_interval_sec: Mapped[float] = mapped_column(Float, default=5.0, nullable=False)
    heartbeat_interval_sec: Mapped[float] = mapped_column(Float, default=30.0, nullable=False)
    seed: Mapped[int | None] = mapped_column(Integer, nullable=True)
    step_index: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sequence_counter: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    outbox_max_size: Mapped[int] = mapped_column(Integer, default=1000, nullable=False)
    sensor_state_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    config_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    generated_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    published_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    dropped_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    paused_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    stopped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_sample_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    device: Mapped["VirtualDevice"] = relationship("VirtualDevice", back_populates="runtime")


class IndustrialDeviceProfile(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Persistent southbound industrial device connection profile (`industrial_device_profiles`)."""

    __tablename__ = "industrial_device_profiles"

    device_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("virtual_devices.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
        index=True,
    )
    profile_name: Mapped[str] = mapped_column(String(120), default="Modbus TCP Printer", nullable=False)
    protocol: Mapped[ProtocolType] = mapped_column(
        Enum(ProtocolType), default=ProtocolType.MODBUS, nullable=False
    )
    host: Mapped[str] = mapped_column(String(255), default="127.0.0.1", nullable=False)
    port: Mapped[int] = mapped_column(Integer, default=1502, nullable=False)
    unit_id: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    poll_interval_sec: Mapped[float] = mapped_column(Float, default=5.0, nullable=False)
    timeout_sec: Mapped[float] = mapped_column(Float, default=3.0, nullable=False)
    server_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    read_only: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    machine_connection_state: Mapped[ConnectionState] = mapped_column(
        Enum(ConnectionState), default=ConnectionState.DISCONNECTED, nullable=False
    )
    read_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    reconnect_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_diagnostic_read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_diagnostic_status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sync_status: Mapped[str] = mapped_column(String(32), default="LOCAL_ONLY", nullable=False)
    last_sync_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    config_source: Mapped[str] = mapped_column(String(32), default="LOCAL", nullable=False)
    config_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    device: Mapped["VirtualDevice"] = relationship("VirtualDevice", back_populates="industrial_profile")
    register_mappings: Mapped[list["ModbusRegisterMapping"]] = relationship(
        "ModbusRegisterMapping",
        back_populates="profile",
        cascade="all, delete-orphan",
        order_by="ModbusRegisterMapping.register_address",
    )


class ModbusRegisterMapping(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Persistent Modbus FC03/FC04 register mapping (`modbus_register_mappings`)."""

    __tablename__ = "modbus_register_mappings"

    profile_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("industrial_device_profiles.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    sensor_id: Mapped[str | None] = mapped_column(
        String(36),
        ForeignKey("virtual_sensors.id", ondelete="SET NULL"),
        nullable=True,
    )
    sensor_code: Mapped[str] = mapped_column(String(64), nullable=False)
    function_code: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    register_address: Mapped[int] = mapped_column(Integer, nullable=False)
    register_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    data_type: Mapped[str] = mapped_column(String(32), default="int16", nullable=False)
    byte_order: Mapped[str] = mapped_column(String(16), default="big", nullable=False)
    word_order: Mapped[str] = mapped_column(String(16), default="big", nullable=False)
    scale: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    offset: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    unit: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_raw_registers_json: Mapped[list[int]] = mapped_column(JSON, default=list, nullable=False)
    last_decoded_value: Mapped[float | None] = mapped_column(Float, nullable=True)
    last_read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    profile: Mapped["IndustrialDeviceProfile"] = relationship(
        "IndustrialDeviceProfile", back_populates="register_mappings"
    )
