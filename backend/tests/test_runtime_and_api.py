"""Integration tests for Phase 3 RuntimeManager, commands, offline recovery, and API."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace

import httpx
import paho.mqtt.client as mqtt

from app.core.config import Settings
from app.core.events import EventBus
from app.core.security import InMemorySecretStore, SecurityManager
from app.database.models.base import CommandStatus, ConnectionState, OperatingState, RuntimeStatus
from app.database.session import create_engine_and_sessionmaker, init_db
from app.main import create_app
from app.modules.runtime.schemas import VirtualDeviceRegisterRequest
from app.runtime.manager import RuntimeManager
from tests.conftest import MockCloudState, build_mock_http_factory


class MockBrokerHub:
    """In-memory fake MQTT broker supporting disconnect simulation and command injection."""

    def __init__(self) -> None:
        self.online: bool = True
        self.reject_auth: bool = False
        self.expected_password: str = "mqtt-secret-123"
        self.published: list[tuple[str, dict, int, bool]] = []
        self.clients: dict[str, "HubPahoClient"] = {}

    def factory(self, client_id: str) -> "HubPahoClient":
        client = HubPahoClient(client_id, self)
        self.clients[client_id] = client
        return client

    def drop_all(self) -> None:
        self.online = False
        for client in list(self.clients.values()):
            client.simulate_drop()

    def inject_command(self, device_id: str, payload: dict) -> None:
        topic = f"localiot/v1/devices/{device_id}/commands"
        for client in list(self.clients.values()):
            if client.connected and any(
                sub_topic in (topic, f"localiot/v1/devices/{device_id}/commands/+")
                for sub_topic, _ in client.subscriptions
            ):
                client.deliver_inbound(topic, payload)


class HubPahoClient:
    def __init__(self, client_id: str, hub: MockBrokerHub) -> None:
        self.client_id = client_id
        self.hub = hub
        self.on_connect = None
        self.on_disconnect = None
        self.on_message = None
        self.username: str | None = None
        self.password: str | None = None
        self.subscriptions: list[tuple[str, int]] = []
        self.connected = False

    def username_pw_set(self, username: str, password: str | None = None) -> None:
        self.username = username
        self.password = password

    def tls_set_context(self, _ctx) -> None:
        return None

    def tls_insecure_set(self, _val: bool) -> None:
        return None

    def connect(self, _host: str, _port: int, _keepalive: int = 60) -> None:
        if not self.hub.online:
            raise OSError("Simulated broker offline")

    def loop_start(self) -> None:
        if self.hub.reject_auth or self.password != self.hub.expected_password:
            if self.on_connect:
                self.on_connect(self, None, None, 5, None)
            return
        self.connected = True
        if self.on_connect:
            self.on_connect(self, None, None, 0, None)

    def loop_stop(self) -> None:
        return None

    def disconnect(self) -> None:
        self.connected = False
        if self.on_disconnect:
            self.on_disconnect(self, None, None, 0, None)

    def simulate_drop(self) -> None:
        if self.connected:
            self.connected = False
            if self.on_disconnect:
                self.on_disconnect(self, None, None, 1, None)

    def subscribe(self, topic: str, qos: int = 0) -> tuple[int, int]:
        self.subscriptions.append((topic, qos))
        return (mqtt.MQTT_ERR_SUCCESS, len(self.subscriptions))

    def publish(self, topic: str, payload: str = "", qos: int = 0, retain: bool = False):
        if not self.hub.online or not self.connected:
            return SimpleNamespace(
                rc=mqtt.MQTT_ERR_NO_CONN,
                wait_for_publish=lambda timeout=None: None,
                is_published=lambda: False,
            )
        self.hub.published.append((topic, json.loads(payload), qos, retain))
        return SimpleNamespace(
            rc=mqtt.MQTT_ERR_SUCCESS,
            wait_for_publish=lambda timeout=None: None,
            is_published=lambda: True,
        )

    def deliver_inbound(self, topic: str, payload_dict: dict) -> None:
        if self.on_message:
            msg = SimpleNamespace(topic=topic, payload=json.dumps(payload_dict).encode("utf-8"))
            self.on_message(self, None, msg)


async def test_runtime_continuous_sampling_offline_buffering_and_commands(tmp_path) -> None:
    db_file = tmp_path / "runtime_int.db"
    templates_dir = tmp_path / "templates"
    templates_dir.mkdir()
    settings = Settings(
        env="test",
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        templates_dir=templates_dir,
        default_sampling_interval_sec=1.0,
        default_heartbeat_interval_sec=5.0,
        mqtt_reconnect_min_delay_sec=0.2,
        mqtt_reconnect_max_delay_sec=1.0,
        log_level="WARNING",
    )
    secret_store = InMemorySecretStore()
    hub = MockBrokerHub()
    mock_cloud = MockCloudState()

    app = create_app(
        settings=settings,
        secret_store=secret_store,
        http_client_factory=build_mock_http_factory(mock_cloud),
        mqtt_client_factory=hub.factory,
    )

    device_uuid = "ec27ba29-67a7-410a-b2c5-5357801a048b"
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # Register 3D printer device via API
            reg_resp = await client.post(
                "/api/v1/runtime/devices",
                json={
                    "cloud_device_id": device_uuid,
                    "name": "Virtual 3D Printer",
                    "code": "VES-3DP-001",
                    "device_type": "printer_3d",
                    "simulation_profile": "printer_3d",
                    "sampling_interval_sec": 1.0,
                    "seed": 123,
                    "mqtt_broker_host": "150.50.170.2",
                    "mqtt_broker_port": 8883,
                    "verify_tls": False,
                    "mqtt_password": "mqtt-secret-123",
                },
            )
            assert reg_resp.status_code == 201
            assert "mqtt-secret-123" not in reg_resp.text
            assert reg_resp.json()["has_mqtt_password"] is True

            # Start simulation
            start_resp = await client.post(f"/api/v1/runtime/devices/{device_uuid}/start")
            assert start_resp.status_code == 200
            assert start_resp.json()["runtime_status"] == RuntimeStatus.RUNNING.value

            # Wait for at least one full sample + heartbeat
            for _ in range(30):
                telemetry_pubs = [
                    p for p in hub.published if p[0] == f"localiot/v1/devices/{device_uuid}/telemetry"
                ]
                if len(telemetry_pubs) >= 4:
                    break
                await asyncio.sleep(0.1)

            telemetry_pubs = [
                p for p in hub.published if p[0] == f"localiot/v1/devices/{device_uuid}/telemetry"
            ]
            assert len(telemetry_pubs) >= 4
            assert {p[1]["sensor"] for p in telemetry_pubs} == {
                "NOZZLE_TEMP",
                "BED_TEMP",
                "POWER",
                "PRINT_PROGRESS",
            }
            assert any(
                p[0] == f"localiot/v1/devices/{device_uuid}/status" for p in hub.published
            )

            # Remote commands via MQTT:
            # 1) SET_SAMPLING_INTERVAL
            hub.inject_command(
                device_uuid,
                {
                    "command_id": "cmd-interval-1",
                    "command_type": "SET_SAMPLING_INTERVAL",
                    "payload": {"sampling_interval_sec": 2},
                },
            )
            # 2) Duplicate of cmd-interval-1 (must be ignored)
            hub.inject_command(
                device_uuid,
                {
                    "command_id": "cmd-interval-1",
                    "command_type": "SET_SAMPLING_INTERVAL",
                    "payload": {"sampling_interval_sec": 99},
                },
            )
            # 3) Expired command
            hub.inject_command(
                device_uuid,
                {
                    "command_id": "cmd-expired-1",
                    "command_type": "PAUSE_SIMULATION",
                    "expires_at": (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(),
                },
            )
            # 4) Unregistered / unimplemented command
            hub.inject_command(
                device_uuid,
                {
                    "command_id": "cmd-unsupported-1",
                    "command_type": "REBOOT_WINDOWS",
                },
            )
            # 5) INJECT_FAULT
            hub.inject_command(
                device_uuid,
                {
                    "command_id": "cmd-fault-1",
                    "command_type": "INJECT_FAULT",
                    "payload": {"fault_type": "THERMAL_RUNAWAY"},
                },
            )
            # 6) CONFIGURE_SENSOR_PROFILES
            hub.inject_command(
                device_uuid,
                {
                    "command_id": "cmd-cfg-1",
                    "command_type": "CONFIGURE_SENSOR_PROFILES",
                    "payload": {"sensor_profiles": {"NOZZLE_TEMP": {"target": 215.0}}},
                },
            )
            # 7) PAUSE_SIMULATION
            hub.inject_command(
                device_uuid,
                {
                    "command_id": "cmd-pause-1",
                    "command_type": "PAUSE_SIMULATION",
                },
            )

            await asyncio.sleep(0.4)

            cmds_resp = await client.get(f"/api/v1/runtime/devices/{device_uuid}/commands")
            assert cmds_resp.status_code == 200
            cmds_by_id = {c["command_id"]: c for c in cmds_resp.json()}
            assert cmds_by_id["cmd-interval-1"]["status"] == CommandStatus.EXECUTED.value
            assert cmds_by_id["cmd-expired-1"]["status"] == CommandStatus.EXPIRED.value
            assert cmds_by_id["cmd-unsupported-1"]["status"] == CommandStatus.FAILED.value
            assert cmds_by_id["cmd-fault-1"]["status"] == CommandStatus.EXECUTED.value
            assert cmds_by_id["cmd-cfg-1"]["status"] == CommandStatus.EXECUTED.value
            assert cmds_by_id["cmd-pause-1"]["status"] == CommandStatus.EXECUTED.value

            # Verify sampling interval remained 2.0 (duplicate 99 ignored) and state is PAUSED + FAULT
            inst = (await client.get(f"/api/v1/runtime/instances/{device_uuid}")).json()
            assert inst["sampling_interval_sec"] == 2.0
            assert inst["runtime_status"] == RuntimeStatus.PAUSED.value
            assert inst["operating_state"] == OperatingState.FAULT.value
            assert inst["connection_state"] == ConnectionState.CONNECTED.value
            assert inst["dedicated_gateway_session"] is False

            # Remote resume via START_SIMULATION (with clear_fault)
            hub.inject_command(
                device_uuid,
                {
                    "command_id": "cmd-start-1",
                    "command_type": "START_SIMULATION",
                    "payload": {"clear_fault": True},
                },
            )
            await asyncio.sleep(0.3)
            inst = (await client.get(f"/api/v1/runtime/instances/{device_uuid}")).json()
            assert inst["runtime_status"] == RuntimeStatus.RUNNING.value

            # Speed up sampling back to 1s and test controlled network interruption -> buffering -> reconnect
            await client.put(
                f"/api/v1/runtime/devices/{device_uuid}/config",
                json={"sampling_interval_sec": 1.0},
            )
            published_before_drop = len(hub.published)
            hub.drop_all()

            for _ in range(25):
                telem_inspect = (await client.get(f"/api/v1/runtime/devices/{device_uuid}/telemetry")).json()
                if telem_inspect["outbox"]["queue_depth"] >= 4:
                    break
                await asyncio.sleep(0.1)

            telem_inspect = (await client.get(f"/api/v1/runtime/devices/{device_uuid}/telemetry")).json()
            assert telem_inspect["runtime_status"] == RuntimeStatus.RUNNING.value
            assert telem_inspect["connection_state"] == ConnectionState.OFFLINE_BUFFERING.value
            assert telem_inspect["outbox"]["queue_depth"] >= 4
            buffered_ts = telem_inspect["pending_messages"][0]["payload_json"]["timestamp"]

            # Reconnect broker and verify buffered messages drain with original timestamps preserved
            hub.online = True
            for _ in range(30):
                telem_after = (await client.get(f"/api/v1/runtime/devices/{device_uuid}/telemetry")).json()
                if (
                    telem_after["connection_state"] == ConnectionState.CONNECTED.value
                    and telem_after["outbox"]["queue_depth"] == 0
                ):
                    break
                await asyncio.sleep(0.1)

            telem_after = (await client.get(f"/api/v1/runtime/devices/{device_uuid}/telemetry")).json()
            assert telem_after["connection_state"] == ConnectionState.CONNECTED.value
            assert telem_after["outbox"]["queue_depth"] == 0
            drained_payloads = [p[1] for p in hub.published[published_before_drop:] if "sensor" in p[1]]
            assert any(p["timestamp"] == buffered_ts for p in drained_payloads)

            # Dashboard endpoint check
            dash_resp = await client.get("/dashboard")
            assert dash_resp.status_code == 200
            assert "LocalIoTCloud Virtual Edge Simulator" in dash_resp.text


async def test_multiple_concurrent_devices_and_restart_without_duplicates(tmp_path) -> None:
    db_file = tmp_path / "multi_restart.db"
    templates_dir = tmp_path / "templates"
    templates_dir.mkdir()
    settings = Settings(
        env="test",
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        templates_dir=templates_dir,
        default_sampling_interval_sec=1.0,
        mqtt_reconnect_min_delay_sec=0.2,
        log_level="WARNING",
    )
    secret_store = InMemorySecretStore()
    hub = MockBrokerHub()

    engine, session_factory = create_engine_and_sessionmaker(settings.database_url)
    try:
        await init_db(engine)
        mgr1 = RuntimeManager(
            session_factory=session_factory,
            security_manager=SecurityManager(secret_store=secret_store),
            event_bus=EventBus(),
            settings=settings,
            mqtt_client_factory=hub.factory,
        )
        await mgr1.startup()

        # Register two independent virtual devices via RuntimeService
        from app.modules.cloud_connection.service import CloudConnectionService
        from app.modules.runtime.service import RuntimeService

        async with session_factory() as session:
            svc = RuntimeService(
                session=session,
                security_manager=SecurityManager(secret_store=secret_store),
                runtime_manager=mgr1,
                settings=settings,
                cloud_service=CloudConnectionService(session, SecurityManager(secret_store), EventBus()),
            )
            await svc.register_device(
                VirtualDeviceRegisterRequest(
                    cloud_device_id="dev-a",
                    name="Printer A",
                    code="PR-A",
                    mqtt_broker_host="150.50.170.2",
                    verify_tls=False,
                    mqtt_password="mqtt-secret-123",
                    sampling_interval_sec=1.0,
                )
            )
            await svc.register_device(
                VirtualDeviceRegisterRequest(
                    cloud_device_id="dev-b",
                    name="Printer B",
                    code="PR-B",
                    mqtt_broker_host="150.50.170.2",
                    verify_tls=False,
                    mqtt_password="mqtt-secret-123",
                    sampling_interval_sec=1.0,
                )
            )

        await mgr1.start_device("dev-a")
        await mgr1.start_device("dev-a")  # Idempotent call must NOT duplicate runner
        await mgr1.start_device("dev-b")
        assert mgr1.active_runner_count() == 2

        await asyncio.sleep(0.35)
        await mgr1.shutdown()
        assert mgr1.active_runner_count() == 0

        # Restart RuntimeManager against the same SQLite DB -> resumes both with no duplicates
        mgr2 = RuntimeManager(
            session_factory=session_factory,
            security_manager=SecurityManager(secret_store=secret_store),
            event_bus=EventBus(),
            settings=settings,
            mqtt_client_factory=hub.factory,
        )
        await mgr2.startup()
        await mgr2.startup()  # Second startup call must be idempotent
        assert mgr2.active_runner_count() == 2
        await mgr2.shutdown()
    finally:
        await engine.dispose()


async def test_load_cloud_devices_integration(api_client, mock_cloud_state, tmp_path) -> None:
    client, app = api_client
    # Extend mock transport on the test app to serve gateways, devices, sensors
    ca_cert = tmp_path / "ca.pem"
    ca_cert.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", encoding="utf-8")

    # Save a cloud connection first
    conn_resp = await client.post(
        "/api/v1/cloud-connections/",
        json={
            "name": "PC1",
            "base_url": "https://150.50.170.2:443",
            "verify_tls": True,
            "ca_cert_path": str(ca_cert),
            "project_id": "proj-1",
        },
    )
    assert conn_resp.status_code == 201
    conn_id = conn_resp.json()["id"]

    # Auth with token
    await client.post(
        f"/api/v1/cloud-connections/{conn_id}/authenticate",
        json={"token": mock_cloud_state.expected_token},
    )

    # Swap app's http_client_factory to include gateways/devices/sensors endpoints
    def _rich_handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/v1/projects/proj-1/gateways/":
            return httpx.Response(200, json=[{"id": "gw-cloud-1", "code": "GW1", "name": "Edge GW"}])
        if path == "/api/v1/gateways/gw-cloud-1/devices/":
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "ec27ba29-67a7-410a-b2c5-5357801a048b",
                        "code": "VES-3DP-001",
                        "name": "Virtual 3D Printer",
                        "device_type": "printer_3d",
                    }
                ],
            )
        if path == "/api/v1/devices/ec27ba29-67a7-410a-b2c5-5357801a048b/sensors/":
            return httpx.Response(
                200,
                json=[
                    {"id": "s1", "code": "NOZZLE_TEMP", "name": "Nozzle Temp", "unit": "°C"},
                    {"id": "s2", "code": "BED_TEMP", "name": "Bed Temp", "unit": "°C"},
                    {"id": "s3", "code": "POWER", "name": "Power", "unit": "W"},
                    {"id": "s4", "code": "PRINT_PROGRESS", "name": "Progress", "unit": "%"},
                ],
            )
        if path == "/api/v1/devices/ec27ba29-67a7-410a-b2c5-5357801a048b/capabilities":
            return httpx.Response(404, json={"detail": "not found"})
        return httpx.Response(404, json={"detail": path})

    rich_transport = httpx.MockTransport(_rich_handler)
    app.state.http_client_factory = lambda verify, timeout: httpx.AsyncClient(
        transport=rich_transport, timeout=timeout
    )

    load_resp = await client.post(
        f"/api/v1/runtime/cloud-connections/{conn_id}/load-devices",
        json={"project_id": "proj-1"},
    )
    assert load_resp.status_code == 200
    body = load_resp.json()
    assert body["gateways_loaded"] == 1
    assert body["devices_loaded"] == 1
    assert body["sensors_loaded"] == 4
    assert body["instances"][0]["simulation_profile"] == "printer_3d"
    assert {s["sensor_code"] for s in body["instances"][0]["sensors"]} == {
        "NOZZLE_TEMP",
        "BED_TEMP",
        "POWER",
        "PRINT_PROGRESS",
    }
