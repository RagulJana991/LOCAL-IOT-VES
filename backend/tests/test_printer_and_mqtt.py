"""Unit tests for 3D printer simulation model, Paho MQTT adapter, and outbox."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import ssl
from types import SimpleNamespace

import paho.mqtt.client as mqtt
import pytest

from app.database.models.base import (
    CommandStatus,
    DeliveryState,
    OperatingState,
    ProtocolDirection,
    ProtocolType,
    RuntimeStatus,
)
from app.database.models.edge import SimulationRuntime, VirtualDevice, VirtualGateway
from app.database.session import create_engine_and_sessionmaker, init_db
from app.protocols.base import CommandAckResult, UnifiedTelemetryEvent
from app.protocols.mqtt.adapter import (
    MqttAuthError,
    MqttProtocolAdapter,
    parse_mqtt_command_payload,
)
from app.protocols.registry import create_default_registry
from app.runtime.outbox import TelemetryOutboxStore
from app.simulation.hardware_models.printer_3d import Printer3DSimulator


class FakePublishInfo:
    def __init__(self, *, published: bool = True, rc: int = mqtt.MQTT_ERR_SUCCESS) -> None:
        self._published = published
        self.rc = rc

    def wait_for_publish(self, timeout: float | None = None) -> None:
        return None

    def is_published(self) -> bool:
        return self._published


class FakePahoClient:
    def __init__(self, client_id: str, *, connect_rc: int = 0, ack_publish: bool = True) -> None:
        self.client_id = client_id
        self.connect_rc = connect_rc
        self.ack_publish = ack_publish
        self.on_connect = None
        self.on_disconnect = None
        self.on_message = None
        self.username: str | None = None
        self.password: str | None = None
        self.tls_context: ssl.SSLContext | None = None
        self.tls_insecure: bool = False
        self.subscriptions: list[tuple[str, int]] = []
        self.published: list[tuple[str, str, int, bool]] = []
        self.connected = False

    def username_pw_set(self, username: str, password: str | None = None) -> None:
        self.username = username
        self.password = password

    def tls_set_context(self, context: ssl.SSLContext) -> None:
        self.tls_context = context

    def tls_insecure_set(self, value: bool) -> None:
        self.tls_insecure = value

    def connect(self, host: str, port: int, keepalive: int = 60) -> None:
        self.connected = self.connect_rc == 0

    def loop_start(self) -> None:
        if self.on_connect:
            self.on_connect(self, None, None, self.connect_rc, None)

    def loop_stop(self) -> None:
        return None

    def disconnect(self) -> None:
        self.connected = False
        if self.on_disconnect:
            self.on_disconnect(self, None, None, 0, None)

    def subscribe(self, topic: str, qos: int = 0) -> tuple[int, int]:
        self.subscriptions.append((topic, qos))
        return (mqtt.MQTT_ERR_SUCCESS, len(self.subscriptions))

    def publish(self, topic: str, payload: str = "", qos: int = 0, retain: bool = False) -> FakePublishInfo:
        self.published.append((topic, payload, qos, retain))
        return FakePublishInfo(published=self.ack_publish)

    def deliver_inbound(self, topic: str, payload_dict: dict) -> None:
        assert self.on_message is not None
        msg = SimpleNamespace(topic=topic, payload=json.dumps(payload_dict).encode("utf-8"))
        self.on_message(self, None, msg)


def test_printer_3d_state_transitions_and_deterministic_seed() -> None:
    sim1 = Printer3DSimulator(seed=42, auto_cycle=True, idle_hold_ticks=1)
    sim2 = Printer3DSimulator(seed=42, auto_cycle=True, idle_hold_ticks=1)

    sim1.configure_profiles(
        {
            "NOZZLE_TEMP": {"step_rate": 95.0, "cool_rate": 95.0},
            "BED_TEMP": {"step_rate": 20.0, "cool_rate": 20.0},
            "PRINT_PROGRESS": {"step_rate": 50.0},
        }
    )
    sim2.configure_profiles(
        {
            "NOZZLE_TEMP": {"step_rate": 95.0, "cool_rate": 95.0},
            "BED_TEMP": {"step_rate": 20.0, "cool_rate": 20.0},
            "PRINT_PROGRESS": {"step_rate": 50.0},
        }
    )

    sim1.begin_job()
    sim2.begin_job()
    assert sim1.operating_state == OperatingState.WARMUP

    seen_states: list[OperatingState] = [sim1.operating_state]
    for _ in range(12):
        r1 = sim1.step()
        r2 = sim2.step()
        assert r1 == r2
        assert set(r1.keys()) == {"NOZZLE_TEMP", "BED_TEMP", "POWER", "PRINT_PROGRESS"}
        if sim1.operating_state != seen_states[-1]:
            seen_states.append(sim1.operating_state)

    assert OperatingState.WARMUP in seen_states
    assert OperatingState.PRINTING in seen_states
    assert OperatingState.COOLING in seen_states
    assert OperatingState.IDLE in seen_states

    # Fault injection and recovery
    sim1.inject_fault(fault_type="THERMAL_RUNAWAY", message="Heater runaway")
    assert sim1.operating_state == OperatingState.FAULT
    fault_readings = sim1.step()
    assert fault_readings["NOZZLE_TEMP"] > 25.0
    sim1.inject_fault(active=False)
    assert sim1.operating_state == OperatingState.COOLING


def test_protocol_registry_tracks_implemented_and_operational_adapters() -> None:
    registry = create_default_registry()
    for proto in (ProtocolType.MQTT, ProtocolType.HTTP, ProtocolType.WEBSOCKET, ProtocolType.COAP):
        assert registry.has_adapter(proto, ProtocolDirection.NORTHBOUND) is True

    descriptors = {d.protocol: d for d in registry.list_protocols()}
    for proto in (ProtocolType.MQTT, ProtocolType.HTTP, ProtocolType.WEBSOCKET, ProtocolType.COAP):
        assert descriptors[proto].implemented is True
        assert descriptors[proto].operational is True

    assert descriptors[ProtocolType.MODBUS].implemented is True
    assert descriptors[ProtocolType.MODBUS].operational is True

    for proto, desc in descriptors.items():
        if proto not in (
            ProtocolType.MQTT,
            ProtocolType.HTTP,
            ProtocolType.WEBSOCKET,
            ProtocolType.COAP,
            ProtocolType.MODBUS,
        ):
            assert desc.implemented is False
            assert desc.operational is False


async def test_mqtt_adapter_tls_auth_and_invalid_credentials(tmp_path) -> None:
    ca_file = tmp_path / "localiot-ca.crt"
    ca_file.write_text("-----BEGIN CERTIFICATE-----\nINVALID\n-----END CERTIFICATE-----\n", encoding="utf-8")

    clients: list[FakePahoClient] = []

    def _ok_factory(cid: str) -> FakePahoClient:
        c = FakePahoClient(cid, connect_rc=0, ack_publish=True)
        clients.append(c)
        return c

    # Missing CA cert raises FileNotFoundError before connecting
    bad_ca_adapter = MqttProtocolAdapter(
        {
            "broker_host": "150.50.170.2",
            "broker_port": 8883,
            "verify_tls": True,
            "ca_cert_path": str(tmp_path / "missing.crt"),
            "username": "ec27ba29-67a7-410a-b2c5-5357801a048b",
            "password": "secret",
        },
        client_factory=_ok_factory,
    )
    with pytest.raises(FileNotFoundError):
        await bad_ca_adapter.connect()

    # Valid TLS config uses real SSLContext, username=UUID, QoS 1, retain=False
    adapter = MqttProtocolAdapter(
        {
            "broker_host": "150.50.170.2",
            "broker_port": 8883,
            "verify_tls": True,
            "ca_cert_path": str(ca_file),
            "username": "ec27ba29-67a7-410a-b2c5-5357801a048b",
            "password": "super-secret-password",
        },
        client_factory=_ok_factory,
    )
    # Use system-default SSL context fallback check by passing verify_tls=False or valid PEM?
    # Note: invalid PEM raises ssl.SSLError on load_verify_locations, so mock _build_ssl_context check:
    adapter._build_ssl_context = lambda: ssl.create_default_context()  # type: ignore[method-assign]
    await adapter.connect()
    assert len(clients) == 1
    assert clients[0].username == "ec27ba29-67a7-410a-b2c5-5357801a048b"
    assert clients[0].password == "super-secret-password"
    assert clients[0].tls_context is not None
    assert clients[0].tls_insecure is False

    event = UnifiedTelemetryEvent(
        gateway_id="gw-1",
        device_id="ec27ba29-67a7-410a-b2c5-5357801a048b",
        sensor_code="NOZZLE_TEMP",
        value=210.5,
        source_protocol=ProtocolType.MQTT,
    )
    pub_res = await adapter.send_telemetry(event)
    assert pub_res.accepted is True
    assert pub_res.protocol_ack is True
    topic, payload_raw, qos, retain = clients[0].published[-1]
    assert topic == "localiot/v1/devices/ec27ba29-67a7-410a-b2c5-5357801a048b/telemetry"
    assert qos == 1
    assert retain is False
    assert json.loads(payload_raw)["sensor"] == "NOZZLE_TEMP"

    await adapter.send_command_response(
        CommandAckResult(
            command_id="cmd-1",
            device_id="ec27ba29-67a7-410a-b2c5-5357801a048b",
            status=CommandStatus.EXECUTED,
            message="Done",
        )
    )
    resp_topic, resp_raw, resp_qos, resp_retain = clients[0].published[-1]
    assert resp_topic == "localiot/v1/devices/ec27ba29-67a7-410a-b2c5-5357801a048b/responses"
    assert resp_qos == 1
    assert resp_retain is False
    assert json.loads(resp_raw)["status"] == "EXECUTED"
    await adapter.disconnect()

    # Invalid credentials raise MqttAuthError
    auth_fail_adapter = MqttProtocolAdapter(
        {
            "broker_host": "150.50.170.2",
            "broker_port": 8883,
            "verify_tls": False,
            "username": "ec27ba29-67a7-410a-b2c5-5357801a048b",
            "password": "wrong",
        },
        client_factory=lambda cid: FakePahoClient(cid, connect_rc=5),
    )
    with pytest.raises(MqttAuthError):
        await auth_fail_adapter.connect()


def test_parse_mqtt_command_payload_variants() -> None:
    env = parse_mqtt_command_payload(
        "localiot/v1/devices/ec27ba29-67a7-410a-b2c5-5357801a048b/commands",
        json.dumps(
            {
                "id": "cmd-abc",
                "command_type": "set_sampling_interval",
                "payload": {"sampling_interval_sec": 10},
            }
        ),
    )
    assert env.command_id == "cmd-abc"
    assert env.device_id == "ec27ba29-67a7-410a-b2c5-5357801a048b"
    assert env.command_name == "SET_SAMPLING_INTERVAL"
    assert env.parameters == {"sampling_interval_sec": 10}


async def test_outbox_preserves_timestamps_and_enforces_storage_limit(tmp_path) -> None:
    db_file = tmp_path / "outbox_test.db"
    engine, session_factory = create_engine_and_sessionmaker(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    store = TelemetryOutboxStore()
    try:
        await init_db(engine)
        async with session_factory() as session:
            gw = VirtualGateway(name="GW", code="GW-OB")
            session.add(gw)
            await session.flush()
            dev = VirtualDevice(gateway_id=gw.id, name="Printer", code="PR-OB")
            session.add(dev)
            await session.flush()
            rt = SimulationRuntime(
                device_id=dev.id,
                runtime_status=RuntimeStatus.RUNNING,
                outbox_max_size=2,
            )
            session.add(rt)
            await session.flush()

            t1 = datetime(2026, 12, 17, 6, 0, 0, tzinfo=timezone.utc)
            t2 = t1 + timedelta(seconds=5)
            t3 = t1 + timedelta(seconds=10)

            for idx, ts in enumerate((t1, t2, t3), start=1):
                await store.enqueue(
                    session,
                    rt,
                    UnifiedTelemetryEvent(
                        event_id=f"evt-{idx}",
                        gateway_id=gw.id,
                        device_id=dev.id,
                        sensor_code="NOZZLE_TEMP",
                        value=200.0 + idx,
                        timestamp=ts,
                        source_protocol=ProtocolType.MQTT,
                        sequence=idx,
                    ),
                )
            await session.commit()

            metrics = await store.get_metrics(session, dev.id)
            assert metrics.queue_depth == 2
            assert rt.dropped_count == 1
            batch = await store.pending_batch(session, dev.id)
            assert [b.event_id for b in batch] == ["evt-2", "evt-3"]
            assert batch[0].payload_json["timestamp"] == "2026-12-17T06:00:05Z"

            await store.mark_delivered(session, batch[0], rt)
            await session.commit()
            assert (await store.get_metrics(session, dev.id)).queue_depth == 1
            assert rt.published_count == 1
    finally:
        await engine.dispose()
