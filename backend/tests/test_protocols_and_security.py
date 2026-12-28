"""Tests for protocol adapter contracts, registry, and security manager."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.core.events import EventBus, SimulatorEvent
from app.core.security import InMemorySecretStore, SecurityManager
from app.database.models.base import DeliveryState, ProtocolDirection, ProtocolType
from app.protocols.base import (
    AdapterStatus,
    BaseProtocolAdapter,
    ProtocolCapability,
    PublishResult,
    UnifiedTelemetryEvent,
)
from app.protocols.registry import create_default_registry


class DummyMqttAdapter(BaseProtocolAdapter):
    protocol = ProtocolType.MQTT
    direction = ProtocolDirection.NORTHBOUND

    def capabilities(self) -> frozenset[ProtocolCapability]:
        return frozenset(
            {
                ProtocolCapability.TELEMETRY_PUBLISH,
                ProtocolCapability.HEALTH_CHECK,
                ProtocolCapability.TLS_SUPPORT,
            }
        )

    async def connect(self) -> None:
        self._status = AdapterStatus.CONNECTED
        self._connected_at = datetime.now(timezone.utc)

    async def disconnect(self) -> None:
        self._status = AdapterStatus.DISCONNECTED

    async def send_telemetry(self, event: UnifiedTelemetryEvent) -> PublishResult:
        self._tx_count += 1
        return PublishResult(
            accepted=True,
            delivery_state=DeliveryState.ACCEPTED,
            protocol_ack=True,
        )


def test_unified_telemetry_event_mapping() -> None:
    ts = datetime(2026, 12, 15, 6, 30, 0, tzinfo=timezone.utc)
    event = UnifiedTelemetryEvent(
        event_id="evt-123",
        gateway_id="gw-uuid",
        device_id="dev-uuid",
        sensor_code="TEMP",
        value=32.5,
        unit="celsius",
        timestamp=ts,
        source_protocol=ProtocolType.MODBUS,
        sequence=1024,
    )
    assert event.to_cloud_payload() == {
        "sensor": "TEMP",
        "value": 32.5,
        "timestamp": "2026-12-15T06:30:00Z",
    }
    assert event.mqtt_telemetry_topic() == "localiot/v1/devices/dev-uuid/telemetry"
    assert event.mqtt_status_topic() == "localiot/v1/devices/dev-uuid/status"


async def test_protocol_registry_and_adapter_lifecycle() -> None:
    registry = create_default_registry()
    protocols = registry.list_protocols()
    assert len(protocols) == 11
    assert protocols[0].priority == "P0"

    registry.register_adapter(
        ProtocolType.MQTT,
        ProtocolDirection.NORTHBOUND,
        lambda cfg: DummyMqttAdapter(cfg),
    )
    assert registry.has_adapter(ProtocolType.MQTT, ProtocolDirection.NORTHBOUND)

    adapter = registry.create_adapter(
        ProtocolType.MQTT,
        ProtocolDirection.NORTHBOUND,
        {"broker": "cloud.local"},
    )
    await adapter.connect()
    result = await adapter.send_telemetry(
        UnifiedTelemetryEvent(
            gateway_id="gw-1",
            device_id="dev-1",
            sensor_code="TEMP",
            value=24.1,
            source_protocol=ProtocolType.MODBUS,
        )
    )
    assert result.accepted is True
    health = await adapter.health_check()
    assert health.status == AdapterStatus.CONNECTED
    assert health.tx_count == 1
    await adapter.disconnect()


def test_security_manager_secrets_allowlist_and_redaction(tmp_path) -> None:
    store = InMemorySecretStore()
    sec = SecurityManager(secret_store=store)

    service, user, fp = sec.store_secret("cloud_connection", "conn-1", "bearer", "super-secret")
    assert sec.retrieve_secret(service, user) == "super-secret"
    assert len(fp) == 16
    assert "super-secret" not in fp

    assert sec.is_command_allowed("START_MOTOR") is True
    assert sec.is_command_allowed("start_motor") is True
    assert sec.is_command_allowed("RUN_SHELL") is False

    redacted = sec.redact_dict({"username": "op", "password": "secret", "nested": {"api_key": "k"}})
    assert redacted["password"] == "***REDACTED***"
    assert redacted["nested"]["api_key"] == "***REDACTED***"
    assert redacted["username"] == "op"

    ca_file = tmp_path / "ca.crt"
    ca_file.write_text("dummy-pem", encoding="utf-8")
    assert sec.validate_ca_cert_path(str(ca_file)) == ca_file.resolve()
    with pytest.raises(FileNotFoundError):
        sec.validate_ca_cert_path(str(tmp_path / "missing.crt"))


async def test_event_bus_publishes_and_isolates_failures() -> None:
    bus = EventBus()
    received: list[SimulatorEvent] = []

    async def broken_handler(_event: SimulatorEvent) -> None:
        raise RuntimeError("boom")

    def healthy_handler(event: SimulatorEvent) -> None:
        received.append(event)

    bus.subscribe("test.event", broken_handler)
    bus.subscribe("*", healthy_handler)

    await bus.publish(SimulatorEvent(event_type="test.event", source="unit_test", payload={"x": 1}))
    assert len(received) == 1
    assert received[0].payload == {"x": 1}
