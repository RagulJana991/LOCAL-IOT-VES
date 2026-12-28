"""Pydantic schemas for the Phase 3 Simulation Runtime API."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.database.models.base import (
    AdminState,
    CommandStatus,
    ConnectionState,
    DeliveryState,
    OperatingState,
    ProtocolType,
    ProvisioningState,
    RuntimeStatus,
)


class SensorRuntimeRead(BaseModel):
    """Virtual sensor configuration and latest generated reading."""

    id: str
    cloud_sensor_id: str | None = None
    sensor_code: str
    name: str
    unit: str
    generator_mode: str
    generator_config: dict[str, Any] = Field(default_factory=dict)
    sampling_interval_sec: float | None = None
    calibration_offset: float = 0.0
    calibration_scale: float = 1.0
    is_enabled: bool = True
    last_value: float | None = None
    last_sampled_at: datetime | None = None


class ModbusRegisterMappingRead(BaseModel):
    """Persisted read-only Modbus FC03/FC04 register mapping and latest decoded value."""

    id: str | None = None
    sensor_code: str
    function_code: int = 3
    register_address: int
    register_count: int = 1
    data_type: str = "int16"
    byte_order: str = "big"
    word_order: str = "big"
    scale: float = 0.1
    offset: float = 0.0
    unit: str = ""
    is_enabled: bool = True
    last_raw_registers: list[int] = Field(default_factory=list)
    last_decoded_value: float | None = None
    last_read_at: datetime | None = None
    last_error: str | None = None


class ModbusRegisterMappingInput(BaseModel):
    """Configurable read-only Modbus FC03/FC04 register mapping."""

    sensor_code: str = Field(..., min_length=1, max_length=64)
    function_code: int = Field(default=3, ge=3, le=4)
    register_address: int = Field(..., ge=0, le=65535)
    register_count: int = Field(default=1, ge=1, le=2)
    data_type: str = Field(default="int16", pattern="^(int16|uint16|int32|uint32|float32)$")
    byte_order: str = Field(default="big", pattern="^(big|little)$")
    word_order: str = Field(default="big", pattern="^(big|little)$")
    scale: float = 0.1
    offset: float = 0.0
    unit: str = ""
    is_enabled: bool = True


class ModbusProfileRead(BaseModel):
    """Industrial Modbus TCP profile, machine connectivity state, and register diagnostics."""

    profile_id: str
    device_id: str
    profile_name: str
    protocol: ProtocolType = ProtocolType.MODBUS
    host: str = "127.0.0.1"
    port: int = 1502
    unit_id: int = 1
    poll_interval_sec: float = 5.0
    timeout_sec: float = 3.0
    server_enabled: bool = True
    read_only: bool = True
    machine_connection_state: ConnectionState = ConnectionState.DISCONNECTED
    modbus_server_running: bool = False
    virtual_server_state: str = "STOPPED"
    modbus_acquisition_health: str = "IDLE"
    read_count: int = 0
    error_count: int = 0
    reconnect_count: int = 0
    last_latency_ms: float | None = None
    last_read_at: datetime | None = None
    last_diagnostic_read_at: datetime | None = None
    last_diagnostic_status: str | None = None
    last_synced_at: datetime | None = None
    sync_status: str = "LOCAL_ONLY"
    last_sync_error: str | None = None
    config_source: str = "LOCAL"
    last_error: str | None = None
    register_mappings: list[ModbusRegisterMappingRead] = Field(default_factory=list)


class ModbusConfigUpdateRequest(BaseModel):
    """Configure read-only Modbus TCP polling and virtual server settings."""

    profile_name: str | None = Field(default=None, min_length=1, max_length=120)
    host: str | None = Field(default=None, min_length=1, max_length=255)
    port: int | None = Field(default=None, ge=1, le=65535)
    unit_id: int | None = Field(default=None, ge=0, le=247)
    poll_interval_sec: float | None = Field(default=None, ge=1.0, le=3600.0)
    timeout_sec: float | None = Field(default=None, ge=0.2, le=30.0)
    server_enabled: bool | None = None
    read_only: bool = True
    register_mappings: list[ModbusRegisterMappingInput] | None = None


class OutboxSummaryRead(BaseModel):
    """Offline telemetry buffer queue depth and delivery counters."""

    queue_depth: int = 0
    dead_letter_count: int = 0
    quarantined_count: int = 0
    oldest_pending_at: datetime | None = None
    outbox_max_size: int = 1000
    generated_count: int = 0
    published_count: int = 0
    failed_count: int = 0
    dropped_count: int = 0


class RuntimeInstanceRead(BaseModel):
    """Summary of a configured virtual device simulation instance."""

    device_id: str
    cloud_device_id: str | None = None
    gateway_id: str
    cloud_gateway_id: str | None = None
    cloud_connection_id: str | None = None
    name: str
    code: str
    device_type: str
    northbound_protocol: ProtocolType = ProtocolType.MQTT
    southbound_protocol: ProtocolType | None = None
    simulation_profile: str
    admin_state: AdminState
    connection_state: ConnectionState
    operator_auth_state: ConnectionState | None = None
    machine_connection_state: ConnectionState | None = None
    virtual_server_state: str | None = None
    modbus_acquisition_health: str | None = None
    provisioning_state: ProvisioningState
    runtime_status: RuntimeStatus
    operating_state: OperatingState
    sampling_interval_sec: float
    heartbeat_interval_sec: float
    seed: int | None = None
    step_index: int = 0
    has_mqtt_password: bool = False
    has_device_api_key: bool = False
    adapter_implemented: bool = False
    adapter_operational: bool = False
    readiness_message: str = ""
    southbound_implemented: bool = False
    southbound_operational: bool = False
    southbound_readiness_message: str = ""
    retransmission_count: int = 0
    last_ack_state: str | None = None
    last_stream_id: str | None = None
    last_duplicate: bool = False
    downstream_persisted: bool = False
    protocol_config: dict[str, Any] = Field(default_factory=dict)
    modbus_profile: ModbusProfileRead | None = None
    capabilities: list[str] = Field(default_factory=list)
    sensors: list[SensorRuntimeRead] = Field(default_factory=list)
    outbox: OutboxSummaryRead
    task_active: bool = False
    mqtt_connected: bool = False
    transport_connected: bool = False
    dedicated_gateway_session: bool = False
    last_sample_at: datetime | None = None
    last_heartbeat_at: datetime | None = None
    last_seen_at: datetime | None = None
    last_error: str | None = None


class RuntimeHealthRead(BaseModel):
    """Independent simulation state vs transport connectivity health snapshot."""

    device_id: str
    cloud_device_id: str | None = None
    northbound_protocol: ProtocolType = ProtocolType.MQTT
    southbound_protocol: ProtocolType | None = None
    runtime_status: RuntimeStatus
    operating_state: OperatingState
    connection_state: ConnectionState
    operator_auth_state: ConnectionState | None = None
    machine_connection_state: ConnectionState | None = None
    virtual_server_state: str | None = None
    modbus_acquisition_health: str | None = None
    task_active: bool
    mqtt_connected: bool
    transport_connected: bool = False
    machine_connected: bool = False
    modbus_server_running: bool = False
    adapter_implemented: bool = False
    adapter_operational: bool = False
    readiness_message: str = ""
    southbound_implemented: bool = False
    southbound_operational: bool = False
    southbound_readiness_message: str = ""
    adapter_status: str
    backoff_attempt: int = 0
    next_reconnect_at: datetime | None = None
    tx_count: int = 0
    rx_count: int = 0
    retransmission_count: int = 0
    last_ack_state: str | None = None
    last_stream_id: str | None = None
    last_duplicate: bool = False
    downstream_persisted: bool = False
    has_mqtt_password: bool = False
    has_device_api_key: bool = False
    dedicated_gateway_session: bool = False
    last_sample_at: datetime | None = None
    last_heartbeat_at: datetime | None = None
    last_error: str | None = None
    last_adapter_error: str | None = None
    outbox: OutboxSummaryRead


class VirtualDeviceRegisterRequest(BaseModel):
    """Register or import a local virtual device runtime linked to cloud UUIDs."""

    cloud_connection_id: str | None = None
    cloud_gateway_id: str | None = None
    cloud_device_id: str | None = None
    name: str = Field(..., min_length=1, max_length=120)
    code: str = Field(..., min_length=1, max_length=64)
    device_type: str = Field(default="printer_3d", max_length=64)
    northbound_protocol: ProtocolType = ProtocolType.MQTT
    southbound_protocol: ProtocolType | None = None
    simulation_profile: str = Field(default="printer_3d", max_length=64)
    modbus_host: str = Field(default="127.0.0.1", max_length=255)
    modbus_port: int = Field(default=1502, ge=1, le=65535)
    modbus_unit_id: int = Field(default=1, ge=0, le=247)
    modbus_server_enabled: bool = True
    modbus_registers: list[ModbusRegisterMappingInput] | None = None
    sampling_interval_sec: float = Field(default=5.0, ge=1.0, le=3600.0)
    heartbeat_interval_sec: float = Field(default=30.0, ge=5.0, le=3600.0)
    seed: int | None = None
    outbox_max_size: int = Field(default=1000, ge=1, le=100000)
    mqtt_broker_host: str | None = None
    mqtt_broker_port: int = Field(default=8883, ge=1, le=65535)
    http_base_url: str | None = None
    ws_url: str | None = None
    ws_path: str | None = None
    ws_auth_mode: str = Field(default="ticket", pattern="^(ticket|api_key_header)$")
    coap_auth_mode: str = Field(default="session_aead", pattern="^(session_aead|session_hmac)$")
    coap_base_url: str | None = None
    coap_host: str | None = None
    coap_port: int | None = Field(default=None, ge=1, le=65535)
    coap_path: str | None = None
    ca_cert_path: str | None = None
    verify_tls: bool = True
    mqtt_password: str | None = Field(default=None, repr=False)
    device_api_key: str | None = Field(default=None, repr=False)
    capabilities: list[str] | None = None
    sensors: list[dict[str, Any]] | None = None


class RuntimeConfigUpdateRequest(BaseModel):
    """Update persistent simulation, sampling, outbox, protocol, and sensor profile parameters."""

    northbound_protocol: ProtocolType | None = None
    simulation_profile: str | None = Field(default=None, max_length=64)
    sampling_interval_sec: float | None = Field(default=None, ge=1.0, le=3600.0)
    heartbeat_interval_sec: float | None = Field(default=None, ge=5.0, le=3600.0)
    seed: int | None = None
    outbox_max_size: int | None = Field(default=None, ge=1, le=100000)
    auto_cycle: bool | None = None
    operating_state: OperatingState | None = None
    sensor_profiles: dict[str, dict[str, Any]] | None = None
    capabilities: list[str] | None = None
    mqtt_broker_host: str | None = None
    mqtt_broker_port: int | None = Field(default=None, ge=1, le=65535)
    http_base_url: str | None = None
    ws_url: str | None = None
    ws_path: str | None = None
    ws_auth_mode: str | None = Field(default=None, pattern="^(ticket|api_key_header)$")
    coap_auth_mode: str | None = Field(default=None, pattern="^(session_aead|session_hmac)$")
    coap_base_url: str | None = None
    coap_host: str | None = None
    coap_port: int | None = Field(default=None, ge=1, le=65535)
    coap_path: str | None = None
    ca_cert_path: str | None = None
    verify_tls: bool | None = None
    include_event_id: bool | None = None
    verify_downstream: bool | None = None


class DeviceMqttCredentialRequest(BaseModel):
    """Securely store or rotate a virtual device's protocol credentials."""

    mqtt_password: str | None = Field(default=None, min_length=1, repr=False)
    device_api_key: str | None = Field(default=None, min_length=1, repr=False)


class FaultInjectRequest(BaseModel):
    """Inject or clear a virtual fault on a simulated device."""

    active: bool = True
    fault_type: str = Field(default="THERMAL_RUNAWAY", max_length=64)
    sensor_code: str | None = Field(default=None, max_length=64)
    override_value: float | None = None
    message: str | None = Field(default=None, max_length=255)
    duration_sec: float | None = Field(default=None, gt=0.0)


class LoadCloudDevicesRequest(BaseModel):
    """Request parameters for loading registered cloud devices and sensors into VES."""

    project_id: str | None = None
    gateway_id: str | None = None
    device_id: str | None = None
    simulation_profile: str | None = None
    sync_capabilities: bool = False


class LoadCloudDevicesResult(BaseModel):
    """Summary of cloud gateways, devices, and sensors synchronized into VES."""

    cloud_connection_id: str
    status: str = "success"
    message: str = ""
    auth_required: bool = False
    gateways_loaded: int
    devices_loaded: int
    sensors_loaded: int
    instances: list[RuntimeInstanceRead] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class OutboxItemRead(BaseModel):
    """Serialized pending or failed telemetry outbox item."""

    id: str
    event_id: str
    sensor_code: str
    value: float
    unit: str
    sampled_at: datetime
    sequence: int
    delivery_state: DeliveryState
    retry_count: int
    max_retries: int
    dead_letter: bool
    quarantined: bool = False
    quarantine_reason: str | None = None
    quarantined_at: datetime | None = None
    acquisition_source: str = "SIMULATOR_DIRECT"
    acquisition_protocol: str | None = None
    next_retry_at: datetime | None = None
    last_error: str | None = None
    payload_json: dict[str, Any] = Field(default_factory=dict)


class DeviceTelemetryInspectRead(BaseModel):
    """Latest generated readings alongside outbox queue metrics and pending entries."""

    device_id: str
    cloud_device_id: str | None = None
    runtime_status: RuntimeStatus
    operating_state: OperatingState
    connection_state: ConnectionState
    sensors: list[SensorRuntimeRead] = Field(default_factory=list)
    outbox: OutboxSummaryRead
    pending_messages: list[OutboxItemRead] = Field(default_factory=list)


class CommandHistoryRead(BaseModel):
    """Persisted command execution and deduplication audit entry."""

    id: str
    command_id: str
    device_id: str
    command_name: str
    status: CommandStatus
    payload_json: dict[str, Any] = Field(default_factory=dict)
    response_json: dict[str, Any] = Field(default_factory=dict)
    issued_at: datetime | None = None
    expires_at: datetime | None = None
    executed_at: datetime | None = None
    error_message: str | None = None
    created_at: datetime
