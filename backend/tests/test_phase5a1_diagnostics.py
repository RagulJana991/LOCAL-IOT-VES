"""Phase 5A.1 regression tests: diagnostic polling, provenance, quarantine, and X-Device-Key sync."""

from __future__ import annotations

import asyncio
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import importlib
import json
from pathlib import Path
import socket

import httpx
import pytest
from sqlalchemy import select

from app.core.config import Settings
from app.core.security import InMemorySecretStore
from app.database.models.base import (
    AcquisitionSource,
    AdminState,
    ConnectionState,
    DeliveryState,
    GatewayType,
    ProtocolType,
    ProvisioningState,
    RuntimeStatus,
)
from app.database.models.cloud import CloudConnection
from app.database.models.edge import (
    IndustrialDeviceProfile,
    ModbusRegisterMapping,
    SimulationRuntime,
    VirtualDevice,
    VirtualGateway,
    VirtualSensor,
)
from app.database.models.operations import RuntimeLog, TelemetryOutbox
from app.database.session import create_engine_and_sessionmaker, init_db
from app.main import create_app
from app.protocols.modbus.codec import ModbusRegisterSpec
from app.protocols.modbus.server import VirtualModbusTcpServer
from tests.conftest import MockCloudState, build_mock_http_factory

_mig_5a1 = importlib.import_module("migrations.002_phase5a1_provenance_and_sync")
PRE_MODBUS_TARGET_DEVICE_ID = _mig_5a1.PRE_MODBUS_TARGET_DEVICE_ID


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


async def test_poll_now_while_runtime_stopped_reads_float32_and_cleans_up_temp_server(
    tmp_path,
) -> None:
    db_path = tmp_path / "phase5a1_diag.db"
    port = _free_tcp_port()
    settings = Settings(
        env="test",
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        default_modbus_host="127.0.0.1",
        default_modbus_port=port,
        log_level="WARNING",
    )
    app = create_app(
        settings=settings,
        secret_store=InMemorySecretStore(),
        http_client_factory=build_mock_http_factory(MockCloudState()),
    )

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            reg = await client.post(
                "/api/v1/runtime/devices",
                json={
                    "name": "Diag Printer",
                    "code": "VES-DIAG-01",
                    "northbound_protocol": "MQTT",
                    "southbound_protocol": "MODBUS",
                    "modbus_host": "127.0.0.1",
                    "modbus_port": port,
                    "modbus_unit_id": 1,
                    "modbus_server_enabled": True,
                    "modbus_registers": [
                        {
                            "sensor_code": "NOZZLE_TEMP",
                            "function_code": 3,
                            "register_address": 0,
                            "register_count": 1,
                            "data_type": "uint16",
                            "scale": 0.1,
                            "unit": "°C",
                        },
                        {
                            "sensor_code": "BED_TEMP",
                            "function_code": 3,
                            "register_address": 1,
                            "register_count": 1,
                            "data_type": "uint16",
                            "scale": 0.1,
                            "unit": "°C",
                        },
                        {
                            "sensor_code": "POWER",
                            "function_code": 3,
                            "register_address": 2,
                            "register_count": 2,
                            "data_type": "float32",
                            "byte_order": "big",
                            "word_order": "big",
                            "scale": 1.0,
                            "unit": "W",
                        },
                        {
                            "sensor_code": "PRINT_PROGRESS",
                            "function_code": 3,
                            "register_address": 4,
                            "register_count": 1,
                            "data_type": "uint16",
                            "scale": 0.1,
                            "unit": "%",
                        },
                    ],
                },
            )
            assert reg.status_code == 201, reg.text
            dev_id = reg.json()["device_id"]

            # Runtime is STOPPED; Poll Now must start temporary server, read genuine TCP registers, and clean up
            poll_resp = await client.post(f"/api/v1/runtime/devices/{dev_id}/modbus/poll-once")
            assert poll_resp.status_code == 200, poll_resp.text
            poll = poll_resp.json()

            assert poll["read_count"] == 4
            assert poll["error_count"] == 0
            assert poll["last_diagnostic_status"] == "SUCCESS"
            assert poll["last_diagnostic_read_at"] is not None
            assert poll["modbus_acquisition_health"] == "HEALTHY"
            # Temporary server has been cleaned up, so live state is DISCONNECTED/STOPPED
            assert poll["modbus_server_running"] is False
            assert poll["virtual_server_state"] == "STOPPED"
            assert poll["machine_connection_state"] == ConnectionState.DISCONNECTED.value

            by_code = {m["sensor_code"]: m for m in poll["register_mappings"]}
            assert len(by_code["POWER"]["last_raw_registers"]) == 2
            assert by_code["POWER"]["last_decoded_value"] is not None
            assert by_code["NOZZLE_TEMP"]["last_decoded_value"] is not None
            assert by_code["BED_TEMP"]["last_decoded_value"] is not None
            assert by_code["PRINT_PROGRESS"]["last_decoded_value"] is not None

            # Verify temporary socket was actually released (can bind same port again)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind(("127.0.0.1", port))

            # Verify diagnostic poll did NOT start continuous streaming or enqueue production telemetry
            telem = (await client.get(f"/api/v1/runtime/devices/{dev_id}/telemetry")).json()
            assert telem["runtime_status"] == RuntimeStatus.STOPPED.value
            assert telem["outbox"]["queue_depth"] == 0
            assert telem["outbox"]["generated_count"] == 0
            assert telem["pending_messages"] == []

            # Concurrent diagnostic polls serialize cleanly without port conflicts
            poll_a, poll_b = await asyncio.gather(
                client.post(f"/api/v1/runtime/devices/{dev_id}/modbus/poll-once"),
                client.post(f"/api/v1/runtime/devices/{dev_id}/modbus/poll-once"),
            )
            assert poll_a.status_code == 200
            assert poll_b.status_code == 200
            final_mb = (await client.get(f"/api/v1/runtime/devices/{dev_id}/modbus")).json()
            assert final_mb["read_count"] == 12
            assert final_mb["error_count"] == 0


async def test_poll_now_external_slave_failure_and_port_conflict_do_not_auto_start_server(
    tmp_path,
) -> None:
    db_path = tmp_path / "phase5a1_ext_fail.db"
    port = _free_tcp_port()
    settings = Settings(
        env="test",
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        default_modbus_host="127.0.0.1",
        default_modbus_port=port,
        log_level="WARNING",
    )
    app = create_app(
        settings=settings,
        secret_store=InMemorySecretStore(),
        http_client_factory=build_mock_http_factory(MockCloudState()),
    )

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # 1) External slave mode (server_enabled=False) with nothing listening -> must NOT create temp server
            reg = await client.post(
                "/api/v1/runtime/devices",
                json={
                    "name": "External Slave Printer",
                    "code": "VES-EXT-01",
                    "northbound_protocol": "MQTT",
                    "southbound_protocol": "MODBUS",
                    "modbus_host": "127.0.0.1",
                    "modbus_port": port,
                    "modbus_server_enabled": False,
                },
            )
            dev_id = reg.json()["device_id"]
            fail_poll = (
                await client.post(f"/api/v1/runtime/devices/{dev_id}/modbus/poll-once")
            ).json()
            assert fail_poll["machine_connection_state"] == ConnectionState.UNREACHABLE.value
            assert fail_poll["last_diagnostic_status"] == "FAILED"
            assert fail_poll["modbus_acquisition_health"] == "FAILING"
            assert fail_poll["virtual_server_state"] == "DISABLED"
            assert fail_poll["read_count"] == 0
            assert fail_poll["error_count"] >= 1

            # 2) Port conflict when server_enabled=True and another socket occupies the port
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
                blocker.bind(("127.0.0.1", port))
                blocker.listen(1)
                await client.put(
                    f"/api/v1/runtime/devices/{dev_id}/modbus",
                    json={"host": "127.0.0.1", "port": port, "server_enabled": True},
                )
                conflict_poll = (
                    await client.post(f"/api/v1/runtime/devices/{dev_id}/modbus/poll-once")
                ).json()
                assert conflict_poll["machine_connection_state"] == ConnectionState.ERROR.value
                assert conflict_poll["virtual_server_state"] == "ERROR"
                assert conflict_poll["last_diagnostic_status"] == "FAILED"
                assert "bind failed" in (conflict_poll["last_error"] or "").lower()


async def test_poll_now_preserves_active_runtime_owned_server(tmp_path) -> None:
    db_path = tmp_path / "phase5a1_active_srv.db"
    port = _free_tcp_port()
    settings = Settings(
        env="test",
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        default_modbus_host="127.0.0.1",
        default_modbus_port=port,
        log_level="WARNING",
    )
    app = create_app(
        settings=settings,
        secret_store=InMemorySecretStore(),
        http_client_factory=build_mock_http_factory(MockCloudState()),
    )

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            reg = await client.post(
                "/api/v1/runtime/devices",
                json={
                    "name": "Running Modbus Printer",
                    "code": "VES-RUN-01",
                    "northbound_protocol": "MQTT",
                    "southbound_protocol": "MODBUS",
                    "modbus_host": "127.0.0.1",
                    "modbus_port": port,
                    "modbus_server_enabled": True,
                },
            )
            dev_id = reg.json()["device_id"]
            await client.post(f"/api/v1/runtime/devices/{dev_id}/start")
            await asyncio.sleep(0.4)

            poll = (
                await client.post(f"/api/v1/runtime/devices/{dev_id}/modbus/poll-once")
            ).json()
            assert poll["modbus_server_running"] is True
            assert poll["virtual_server_state"] == "RUNNING"
            assert poll["read_count"] >= 4
            await client.post(f"/api/v1/runtime/devices/{dev_id}/stop")


async def test_device_authenticated_modbus_profile_sync_and_validation_preservation(
    tmp_path,
) -> None:
    db_path = tmp_path / "phase5a1_sync.db"
    secret_store = InMemorySecretStore()
    ca_cert = tmp_path / "ca.pem"
    ca_cert.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", encoding="utf-8")

    sync_state = {
        "mode": "valid",
        "seen_device_key": None,
        "seen_auth_header": None,
        "seen_verify": None,
    }

    def _pc1_handler(request: httpx.Request) -> httpx.Response:
        sync_state["seen_device_key"] = request.headers.get("x-device-key")
        sync_state["seen_auth_header"] = request.headers.get("authorization")
        if request.headers.get("x-device-key") != "dev-api-secret-999":
            return httpx.Response(401, json={"detail": "Invalid X-Device-Key"})
        if sync_state["mode"] == "bad_fc":
            return httpx.Response(
                200,
                json={
                    "device_id": "cloud-mb-sync-1",
                    "register_mappings": [
                        {
                            "sensor_code": "NOZZLE_TEMP",
                            "function_code": 6,  # Write FC must be rejected!
                            "register_address": 0,
                            "register_count": 1,
                            "data_type": "uint16",
                            "scale": 0.1,
                        }
                    ],
                },
            )
        if sync_state["mode"] == "wrong_device":
            return httpx.Response(
                200,
                json={
                    "device_id": "some-other-device",
                    "register_mappings": [
                        {
                            "sensor_code": "NOZZLE_TEMP",
                            "function_code": 3,
                            "register_address": 0,
                            "register_count": 1,
                            "data_type": "uint16",
                            "scale": 0.1,
                        }
                    ],
                },
            )
        return httpx.Response(
            200,
            json={
                "device_id": "cloud-mb-sync-1",
                "host": "127.0.0.1",
                "port": 1502,
                "unit_id": 1,
                "poll_interval_sec": 5,
                "register_mappings": [
                    {
                        "sensor_code": "NOZZLE_TEMP",
                        "function_code": 3,
                        "register_address": 0,
                        "register_count": 1,
                        "data_type": "uint16",
                        "byte_order": "big",
                        "word_order": "big",
                        "scale": 0.1,
                        "offset": 0.0,
                        "unit": "°C",
                    },
                    {
                        "sensor_code": "POWER",
                        "function_code": 3,
                        "register_address": 2,
                        "register_count": 2,
                        "data_type": "float32",
                        "byte_order": "big",
                        "word_order": "big",
                        "scale": 1.0,
                        "offset": 0.0,
                        "unit": "W",
                    },
                ],
            },
        )

    transport_mock = httpx.MockTransport(_pc1_handler)

    def _http_factory(verify, timeout):
        sync_state["seen_verify"] = verify
        return httpx.AsyncClient(transport=transport_mock, timeout=timeout)

    settings = Settings(
        env="test",
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        log_level="WARNING",
    )
    app = create_app(
        settings=settings,
        secret_store=secret_store,
        http_client_factory=_http_factory,
    )

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # Create cloud connection in AUTH_REQUIRED / disconnected state (no operator login!)
            conn_resp = await client.post(
                "/api/v1/cloud-connections/",
                json={
                    "name": "PC1 Sync Test",
                    "base_url": "https://150.50.170.2",
                    "verify_tls": True,
                    "ca_cert_path": str(ca_cert),
                },
            )
            conn_id = conn_resp.json()["id"]

            reg = await client.post(
                "/api/v1/runtime/devices",
                json={
                    "cloud_connection_id": conn_id,
                    "cloud_gateway_id": "gw-sync-1",
                    "cloud_device_id": "cloud-mb-sync-1",
                    "name": "Synced Modbus Printer",
                    "code": "VES-SYNC-01",
                    "northbound_protocol": "MQTT",
                    "southbound_protocol": "MODBUS",
                    "http_base_url": "https://150.50.170.2",
                    "ca_cert_path": str(ca_cert),
                    "verify_tls": True,
                    "device_api_key": "dev-api-secret-999",
                },
            )
            dev_id = reg.json()["device_id"]

            # Sync succeeds using X-Device-Key with NO operator access token
            sync_ok = await client.post(f"/api/v1/runtime/devices/{dev_id}/modbus/sync")
            assert sync_ok.status_code == 200, sync_ok.text
            synced = sync_ok.json()
            assert sync_state["seen_device_key"] == "dev-api-secret-999"
            assert sync_state["seen_auth_header"] is None
            assert sync_state["seen_verify"] == str(ca_cert.resolve())
            assert synced["sync_status"] == "SYNCED"
            assert synced["config_source"] == "PC1_DEVICE_API"
            assert synced["last_synced_at"] is not None
            assert len(synced["register_mappings"]) == 2
            assert synced["register_mappings"][1]["data_type"] == "float32"

            # Failed validation sync MUST NOT replace valid mappings with defaults
            sync_state["mode"] = "bad_fc"
            sync_bad = await client.post(f"/api/v1/runtime/devices/{dev_id}/modbus/sync")
            assert sync_bad.status_code == 422

            sync_state["mode"] = "wrong_device"
            sync_wrong = await client.post(f"/api/v1/runtime/devices/{dev_id}/modbus/sync")
            assert sync_wrong.status_code == 422

            after_fail = (await client.get(f"/api/v1/runtime/devices/{dev_id}/modbus")).json()
            assert after_fail["sync_status"] == "VALIDATION_FAILED"
            assert len(after_fail["register_mappings"]) == 2
            assert after_fail["register_mappings"][1]["data_type"] == "float32"


async def test_pre_modbus_outbox_quarantine_and_no_synthetic_production_publish(
    tmp_path,
) -> None:
    db_path = tmp_path / "phase5a1_quarantine.db"
    engine, session_factory = create_engine_and_sessionmaker(
        f"sqlite+aiosqlite:///{db_path.as_posix()}"
    )
    try:
        await init_db(engine)
        pre_ts = datetime(2026, 12, 18, 7, 40, 8, 910490, tzinfo=timezone.utc)
        profile_ts = datetime(2026, 12, 18, 8, 5, 22, 141600, tzinfo=timezone.utc)

        async with session_factory() as session:
            gw = VirtualGateway(
                name="GW",
                code="GW-Q1",
                gateway_type=GatewayType.MQTT,
                northbound_protocol=ProtocolType.MQTT,
                provisioning_state=ProvisioningState.PROVISIONED,
            )
            session.add(gw)
            await session.flush()

            target_dev = VirtualDevice(
                id=PRE_MODBUS_TARGET_DEVICE_ID,
                gateway_id=gw.id,
                cloud_device_id=PRE_MODBUS_TARGET_DEVICE_ID,
                name="Virtual Modbus 3D Printer",
                code="VES-MB-3DP-01",
                device_type="printer_3d",
                source_protocol=ProtocolType.MODBUS,
            )
            other_dev = VirtualDevice(
                id="other-device-1",
                gateway_id=gw.id,
                cloud_device_id="other-device-1",
                name="Other Printer",
                code="VES-OTH-01",
                device_type="printer_3d",
                source_protocol=ProtocolType.MQTT,
            )
            session.add_all([target_dev, other_dev])
            await session.flush()

            session.add(
                IndustrialDeviceProfile(
                    device_id=target_dev.id,
                    created_at=profile_ts,
                    updated_at=profile_ts,
                )
            )
            for idx, code in enumerate(["NOZZLE_TEMP", "BED_TEMP", "POWER", "PRINT_PROGRESS"], start=1):
                session.add(
                    TelemetryOutbox(
                        event_id=f"pre-evt-{idx}",
                        gateway_id=gw.id,
                        device_id=target_dev.id,
                        sensor_code=code,
                        value=50.0 + idx,
                        unit="°C",
                        sampled_at=pre_ts,
                        source_protocol=ProtocolType.MQTT,
                        sequence=idx,
                        payload_json={"sensor": code, "value": 50.0 + idx},
                        delivery_state=DeliveryState.BUFFERED,
                    )
                )
            # Unrelated device row must stay untouched
            session.add(
                TelemetryOutbox(
                    event_id="other-evt-1",
                    gateway_id=gw.id,
                    device_id=other_dev.id,
                    sensor_code="NOZZLE_TEMP",
                    value=210.0,
                    unit="°C",
                    sampled_at=pre_ts,
                    source_protocol=ProtocolType.MQTT,
                    sequence=1,
                    payload_json={"sensor": "NOZZLE_TEMP", "value": 210.0},
                    delivery_state=DeliveryState.BUFFERED,
                )
            )
            await session.commit()

        # Running init_db triggers idempotent migration quarantine
        await init_db(engine)
        await init_db(engine)  # Idempotent second run

        async with session_factory() as session:
            target_rows = list(
                (
                    await session.execute(
                        select(TelemetryOutbox).where(
                            TelemetryOutbox.device_id == PRE_MODBUS_TARGET_DEVICE_ID
                        )
                    )
                )
                .scalars()
                .all()
            )
            assert len(target_rows) == 4
            assert all(r.quarantined is True for r in target_rows)
            assert all(r.acquisition_source == AcquisitionSource.SIMULATOR_DIRECT.value for r in target_rows)
            assert {r.event_id for r in target_rows} == {f"pre-evt-{i}" for i in range(1, 5)}

            other_row = (
                await session.execute(
                    select(TelemetryOutbox).where(TelemetryOutbox.device_id == "other-device-1")
                )
            ).scalar_one()
            assert other_row.quarantined is False

            audit_logs = list(
                (
                    await session.execute(
                        select(RuntimeLog).where(
                            RuntimeLog.event_type == "OUTBOX_PRE_MODBUS_QUARANTINED"
                        )
                    )
                )
                .scalars()
                .all()
            )
            assert len(audit_logs) == 1
    finally:
        await engine.dispose()

    # Also verify industrial device with offline Modbus slave + NaN register NEVER emits simulator values
    db_path2 = tmp_path / "phase5a1_no_synth.db"
    port2 = _free_tcp_port()
    settings2 = Settings(
        env="test",
        database_url=f"sqlite+aiosqlite:///{db_path2.as_posix()}",
        default_sampling_interval_sec=1.0,
        log_level="WARNING",
    )
    published_http: list[dict] = []

    def _http_ingest(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path.endswith("/heartbeat"):
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path.endswith("/telemetry"):
            published_http.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(202, json={"status": "Accepted"})
        return httpx.Response(404)

    t_ingest = httpx.MockTransport(_http_ingest)
    app2 = create_app(
        settings=settings2,
        secret_store=InMemorySecretStore(),
        adapter_http_client_factory=lambda verify, timeout: httpx.AsyncClient(
            transport=t_ingest, timeout=timeout
        ),
    )
    async with app2.router.lifespan_context(app2):
        transport = httpx.ASGITransport(app=app2)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            reg = await client.post(
                "/api/v1/runtime/devices",
                json={
                    "cloud_device_id": "ind-guard-1",
                    "name": "Industrial Guard Printer",
                    "code": "VES-IND-GUARD",
                    "northbound_protocol": "HTTP",
                    "southbound_protocol": "MODBUS",
                    "http_base_url": "https://150.50.170.2",
                    "verify_tls": False,
                    "device_api_key": "key-123",
                    "modbus_host": "127.0.0.1",
                    "modbus_port": port2,
                    "modbus_server_enabled": False,  # External slave offline!
                    "sampling_interval_sec": 1.0,
                },
            )
            dev_id = reg.json()["device_id"]
            await client.post(f"/api/v1/runtime/devices/{dev_id}/start")
            await asyncio.sleep(1.3)
            await client.post(f"/api/v1/runtime/devices/{dev_id}/stop")

            assert published_http == []
            telem = (await client.get(f"/api/v1/runtime/devices/{dev_id}/telemetry")).json()
            assert telem["outbox"]["queue_depth"] == 0
            assert telem["outbox"]["generated_count"] == 0


async def test_invalid_nan_modbus_reading_never_enters_production_stream(tmp_path) -> None:
    db_path = tmp_path / "phase5a1_nan.db"
    port = _free_tcp_port()
    power_spec = ModbusRegisterSpec(
        sensor_code="POWER",
        function_code=3,
        register_address=2,
        register_count=2,
        data_type="float32",
        byte_order="big",
        word_order="big",
        scale=1.0,
        unit="W",
    )
    ext_server = VirtualModbusTcpServer(
        host="127.0.0.1",
        port=port,
        unit_id=1,
        register_specs=[power_spec],
    )
    await ext_server.start()
    # Write IEEE-754 quiet NaN (0x7FC0, 0x0000) directly into holding registers 2..3
    ext_server._slave.set_internal_values(3, 2, [0x7FC0, 0x0000])

    published_http: list[dict] = []

    def _http_ingest(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path.endswith("/heartbeat"):
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path.endswith("/telemetry"):
            published_http.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(202, json={"status": "Accepted"})
        return httpx.Response(404)

    t_ingest = httpx.MockTransport(_http_ingest)
    settings = Settings(
        env="test",
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        default_sampling_interval_sec=1.0,
        log_level="WARNING",
    )
    app = create_app(
        settings=settings,
        secret_store=InMemorySecretStore(),
        adapter_http_client_factory=lambda verify, timeout: httpx.AsyncClient(
            transport=t_ingest, timeout=timeout
        ),
    )

    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                reg = await client.post(
                    "/api/v1/runtime/devices",
                    json={
                        "cloud_device_id": "nan-guard-1",
                        "name": "NaN Guard Printer",
                        "code": "VES-NAN-01",
                        "northbound_protocol": "HTTP",
                        "southbound_protocol": "MODBUS",
                        "http_base_url": "https://150.50.170.2",
                        "verify_tls": False,
                        "device_api_key": "key-123",
                        "modbus_host": "127.0.0.1",
                        "modbus_port": port,
                        "modbus_server_enabled": False,
                        "modbus_registers": [power_spec.model_dump()],
                        "sampling_interval_sec": 1.0,
                    },
                )
                dev_id = reg.json()["device_id"]

                poll = (
                    await client.post(f"/api/v1/runtime/devices/{dev_id}/modbus/poll-once")
                ).json()
                assert poll["error_count"] >= 1
                assert poll["register_mappings"][0]["last_decoded_value"] is None
                assert "non-finite" in (poll["register_mappings"][0]["last_error"] or "").lower()

                await client.post(f"/api/v1/runtime/devices/{dev_id}/start")
                await asyncio.sleep(1.3)
                await client.post(f"/api/v1/runtime/devices/{dev_id}/stop")

                assert published_http == []
                telem = (await client.get(f"/api/v1/runtime/devices/{dev_id}/telemetry")).json()
                assert telem["outbox"]["queue_depth"] == 0
                assert telem["outbox"]["generated_count"] == 0
    finally:
        await ext_server.stop()


def _load_sanitized_pc1_fixture() -> dict:
    fixture_path = Path(__file__).parent / "fixtures" / "pc1_modbus_profile_sanitized.json"
    return json.loads(fixture_path.read_text(encoding="utf-8"))


async def test_pc1_sensor_mappings_fixture_sync_normalizes_and_preserves_metadata(
    tmp_path,
) -> None:
    db_path = tmp_path / "phase5a1_pc1_fixture.db"
    secret_store = InMemorySecretStore()
    ca_cert = tmp_path / "ca.pem"
    ca_cert.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", encoding="utf-8")
    fixture = _load_sanitized_pc1_fixture()

    sync_state = {
        "payload": deepcopy(fixture),
        "status_code": 200,
        "seen_device_key": None,
        "seen_auth_header": None,
        "seen_verify": None,
    }

    def _pc1_handler(request: httpx.Request) -> httpx.Response:
        sync_state["seen_device_key"] = request.headers.get("x-device-key")
        sync_state["seen_auth_header"] = request.headers.get("authorization")
        if sync_state["status_code"] != 200:
            return httpx.Response(sync_state["status_code"], json={"detail": "error"})
        return httpx.Response(200, json=sync_state["payload"])

    transport_mock = httpx.MockTransport(_pc1_handler)

    def _http_factory(verify, timeout):
        sync_state["seen_verify"] = verify
        return httpx.AsyncClient(transport=transport_mock, timeout=timeout)

    settings = Settings(
        env="test",
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        log_level="WARNING",
    )
    app = create_app(
        settings=settings,
        secret_store=secret_store,
        http_client_factory=_http_factory,
    )

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            conn_resp = await client.post(
                "/api/v1/cloud-connections/",
                json={
                    "name": "PC1 Fixture Sync",
                    "base_url": "https://192.0.2.2",
                    "verify_tls": True,
                    "ca_cert_path": str(ca_cert),
                },
            )
            conn_id = conn_resp.json()["id"]

            reg = await client.post(
                "/api/v1/runtime/devices",
                json={
                    "cloud_connection_id": conn_id,
                    "cloud_gateway_id": fixture["gateway_id"],
                    "cloud_device_id": fixture["device_id"],
                    "name": "Virtual Modbus 3D Printer",
                    "code": "VES-MB-3DP-01",
                    "northbound_protocol": "MQTT",
                    "southbound_protocol": "MODBUS",
                    "http_base_url": "https://192.0.2.2",
                    "ca_cert_path": str(ca_cert),
                    "verify_tls": True,
                    "device_api_key": "fixture-device-key-001",
                    "modbus_host": "127.0.0.1",
                    "modbus_port": 1502,
                    "modbus_unit_id": 1,
                    "modbus_server_enabled": True,
                    "sensors": [
                        {
                            "cloud_sensor_id": item["sensor_id"],
                            "sensor_code": item["sensor_code"],
                            "name": item["sensor_name"],
                            "unit": item["unit"],
                            "sampling_interval_sec": item["polling_interval_sec"],
                        }
                        for item in fixture["sensor_mappings"]
                    ],
                },
            )
            assert reg.status_code == 201, reg.text
            dev_id = reg.json()["device_id"]

            # Put exact matching local specs with a diagnostic reading to verify unchanged diagnostics survive sync
            await client.put(
                f"/api/v1/runtime/devices/{dev_id}/modbus",
                json={
                    "host": "127.0.0.1",
                    "port": 1502,
                    "unit_id": 1,
                    "poll_interval_sec": 5.0,
                    "timeout_sec": 3.0,
                    "server_enabled": True,
                    "register_mappings": [
                        {
                            "sensor_code": item["sensor_code"],
                            "function_code": item["function_code"],
                            "register_address": item["register_address"],
                            "register_count": item["register_count"],
                            "data_type": item["data_type"],
                            "byte_order": item["byte_order"],
                            "word_order": item["word_order"],
                            "scale": item["scale"],
                            "offset": item["offset"],
                            "unit": item["unit"],
                            "is_enabled": True,
                        }
                        for item in fixture["sensor_mappings"]
                    ],
                },
            )
            diag_ts = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
            async with app.state.session_factory() as session:
                nozzle_map = (
                    await session.execute(
                        select(ModbusRegisterMapping).where(
                            ModbusRegisterMapping.sensor_code == "NOZZLE_TEMP"
                        )
                    )
                ).scalar_one()
                nozzle_map.last_raw_registers_json = [2100]
                nozzle_map.last_decoded_value = 210.0
                nozzle_map.last_read_at = diag_ts
                power_map = (
                    await session.execute(
                        select(ModbusRegisterMapping).where(
                            ModbusRegisterMapping.sensor_code == "POWER"
                        )
                    )
                ).scalar_one()
                power_map.last_raw_registers_json = [17159, 0]
                power_map.last_decoded_value = 135.0
                power_map.last_read_at = diag_ts
                await session.commit()

            # Sync actual PC1 sensor_mappings response structure
            sync_resp = await client.post(f"/api/v1/runtime/devices/{dev_id}/modbus/sync")
            assert sync_resp.status_code == 200, sync_resp.text
            synced = sync_resp.json()

            assert sync_state["seen_device_key"] == "fixture-device-key-001"
            assert sync_state["seen_auth_header"] is None
            assert sync_state["seen_verify"] == str(ca_cert.resolve())
            assert synced["sync_status"] == "SYNCED"
            assert synced["last_sync_error"] is None
            assert synced["config_source"] == "PC1_DEVICE_API"
            assert synced["last_synced_at"] is not None
            assert synced["host"] == "192.0.2.10"
            assert synced["port"] == 502
            assert synced["unit_id"] == 1
            assert synced["poll_interval_sec"] == 5.0
            assert synced["timeout_sec"] == 2.0
            assert synced["server_enabled"] is True
            assert synced["read_only"] is True

            assert [m["sensor_code"] for m in synced["register_mappings"]] == [
                "NOZZLE_TEMP",
                "BED_TEMP",
                "POWER",
                "PRINT_PROGRESS",
            ]
            by_code = {m["sensor_code"]: m for m in synced["register_mappings"]}
            assert by_code["NOZZLE_TEMP"]["register_address"] == 0
            assert by_code["NOZZLE_TEMP"]["data_type"] == "uint16"
            assert by_code["NOZZLE_TEMP"]["scale"] == 0.1
            assert by_code["NOZZLE_TEMP"]["unit"] == "°C"
            assert by_code["NOZZLE_TEMP"]["last_decoded_value"] == 210.0
            assert by_code["NOZZLE_TEMP"]["last_raw_registers"] == [2100]

            assert by_code["BED_TEMP"]["register_address"] == 1
            assert by_code["BED_TEMP"]["data_type"] == "uint16"
            assert by_code["BED_TEMP"]["unit"] == "°C"

            assert by_code["POWER"]["register_address"] == 2
            assert by_code["POWER"]["register_count"] == 2
            assert by_code["POWER"]["data_type"] == "float32"
            assert by_code["POWER"]["byte_order"] == "big"
            assert by_code["POWER"]["word_order"] == "big"
            assert by_code["POWER"]["scale"] == 1.0
            assert by_code["POWER"]["offset"] == 0.0
            assert by_code["POWER"]["unit"] == "W"
            assert by_code["POWER"]["last_decoded_value"] == 135.0

            assert by_code["PRINT_PROGRESS"]["register_address"] == 4
            assert by_code["PRINT_PROGRESS"]["function_code"] == 3
            assert by_code["PRINT_PROGRESS"]["data_type"] == "uint16"
            assert by_code["PRINT_PROGRESS"]["scale"] == 0.1
            assert by_code["PRINT_PROGRESS"]["unit"] == "%"

            # Verify PC1 metadata, addressing convention, sensor links, and sync log persisted accurately
            async with app.state.session_factory() as session:
                profile = (
                    await session.execute(
                        select(IndustrialDeviceProfile).where(
                            IndustrialDeviceProfile.device_id == dev_id
                        )
                    )
                ).scalar_one()
                pc1_meta = profile.config_json["pc1_modbus_profile"]
                assert pc1_meta["source_schema"] == "sensor_mappings"
                assert pc1_meta["addressing_convention"] == "ZERO_BASED_REGISTER_OFFSET"
                assert pc1_meta["equipment_protocol"] == "MODBUS_TCP"
                assert pc1_meta["modbus_tcp"]["timeout_ms"] == 2000
                assert pc1_meta["modbus_tcp"]["timeout_sec"] == 2.0
                assert pc1_meta["modbus_tcp"]["retries"] == 2
                assert pc1_meta["modbus_tcp"]["function_code"] == 3
                assert pc1_meta["mqtt_telemetry_topic"] == fixture["mqtt_telemetry_topic"]
                assert pc1_meta["mqtt_status_topic"] == fixture["mqtt_status_topic"]
                assert len(pc1_meta["sensor_mapping_metadata"]) == 4

                sensors = {
                    s.cloud_sensor_id: s
                    for s in (
                        await session.execute(
                            select(VirtualSensor).where(VirtualSensor.device_id == dev_id)
                        )
                    ).scalars().all()
                }
                mappings = {
                    m.sensor_code: m
                    for m in (
                        await session.execute(
                            select(ModbusRegisterMapping).where(
                                ModbusRegisterMapping.profile_id == profile.id
                            )
                        )
                    ).scalars().all()
                }
                for item in fixture["sensor_mappings"]:
                    assert mappings[item["sensor_code"]].sensor_id == sensors[item["sensor_id"]].id

                sync_log = (
                    await session.execute(
                        select(RuntimeLog)
                        .where(RuntimeLog.event_type == "MODBUS_PROFILE_SYNCED")
                        .order_by(RuntimeLog.created_at.desc())
                    )
                ).scalars().first()
                assert sync_log is not None
                assert sync_log.details_json["source_schema"] == "sensor_mappings"
                assert sync_log.details_json["mapping_count"] == 4
                assert sync_log.details_json["timeout_sec"] == 2.0

            # If a subsequent valid sync alters POWER's scale, POWER's stale diagnostic is cleared
            # while unchanged NOZZLE_TEMP's diagnostic reading is preserved.
            changed = deepcopy(fixture)
            for item in changed["sensor_mappings"]:
                if item["sensor_code"] == "POWER":
                    item["scale"] = 0.5
            sync_state["payload"] = changed
            resync = await client.post(f"/api/v1/runtime/devices/{dev_id}/modbus/sync")
            assert resync.status_code == 200
            resync_by_code = {m["sensor_code"]: m for m in resync.json()["register_mappings"]}
            assert resync_by_code["POWER"]["scale"] == 0.5
            assert resync_by_code["POWER"]["last_decoded_value"] is None
            assert resync_by_code["POWER"]["last_raw_registers"] == []
            assert resync_by_code["NOZZLE_TEMP"]["last_decoded_value"] == 210.0


async def test_pc1_sensor_mappings_rejects_malformed_empty_inconsistent_and_preserves_state(
    tmp_path,
) -> None:
    db_path = tmp_path / "phase5a1_pc1_reject.db"
    secret_store = InMemorySecretStore()
    ca_cert = tmp_path / "ca.pem"
    ca_cert.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", encoding="utf-8")
    fixture = _load_sanitized_pc1_fixture()

    sync_state = {"payload": deepcopy(fixture), "status_code": 200}

    def _pc1_handler(request: httpx.Request) -> httpx.Response:
        if sync_state["status_code"] != 200:
            return httpx.Response(sync_state["status_code"], json={"detail": "rejected"})
        return httpx.Response(200, json=sync_state["payload"])

    transport_mock = httpx.MockTransport(_pc1_handler)
    settings = Settings(
        env="test",
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        log_level="WARNING",
    )
    app = create_app(
        settings=settings,
        secret_store=secret_store,
        http_client_factory=lambda verify, timeout: httpx.AsyncClient(
            transport=transport_mock, timeout=timeout
        ),
    )

    def _mutate(fn):
        data = deepcopy(fixture)
        fn(data)
        return data

    invalid_cases = [
        ("non_dict", []),
        ("missing_mappings", {k: v for k, v in fixture.items() if k != "sensor_mappings"}),
        ("empty_sensor_mappings", _mutate(lambda d: d.__setitem__("sensor_mappings", []))),
        ("missing_host", _mutate(lambda d: d["modbus_tcp"].pop("host"))),
        ("blank_host", _mutate(lambda d: d["modbus_tcp"].__setitem__("host", "   "))),
        ("whitespace_host", _mutate(lambda d: d["modbus_tcp"].__setitem__("host", "192.0.2.10 bad"))),
        ("bad_port_zero", _mutate(lambda d: d["modbus_tcp"].__setitem__("port", 0))),
        ("bad_port_bool", _mutate(lambda d: d["modbus_tcp"].__setitem__("port", True))),
        ("bad_unit_id", _mutate(lambda d: d["modbus_tcp"].__setitem__("unit_id", 248))),
        ("bad_poll_interval", _mutate(lambda d: d["modbus_tcp"].__setitem__("polling_interval_sec", 0.5))),
        ("bad_timeout_ms", _mutate(lambda d: d["modbus_tcp"].__setitem__("timeout_ms", 50))),
        ("conflicting_timeout", _mutate(lambda d: d["modbus_tcp"].__setitem__("timeout_sec", 5.0))),
        ("conflicting_host", _mutate(lambda d: d.__setitem__("host", "192.0.2.99"))),
        ("bad_default_fc", _mutate(lambda d: d["modbus_tcp"].__setitem__("function_code", 6))),
        ("bad_equipment_protocol", _mutate(lambda d: d.__setitem__("equipment_protocol", "BACNET"))),
        ("read_only_false", _mutate(lambda d: d.__setitem__("read_only", False))),
        ("wrong_device_code", _mutate(lambda d: d.__setitem__("device_code", "OTHER-01"))),
        ("wrong_gateway_id", _mutate(lambda d: d.__setitem__("gateway_id", "00000000-0000-4000-8000-999999999999"))),
        (
            "duplicate_sensor_code",
            _mutate(lambda d: d["sensor_mappings"].append(deepcopy(d["sensor_mappings"][0]))),
        ),
        (
            "overlapping_registers",
            _mutate(
                lambda d: d["sensor_mappings"][0].__setitem__("register_address", 3)
            ),
        ),
        (
            "mismatched_register_count",
            _mutate(lambda d: d["sensor_mappings"][2].__setitem__("register_count", 1)),
        ),
        (
            "address_overflow",
            _mutate(lambda d: d["sensor_mappings"][2].__setitem__("register_address", 65535)),
        ),
        (
            "negative_register_offset",
            _mutate(lambda d: d["sensor_mappings"][0].__setitem__("register_offset", -1)),
        ),
        (
            "conflicting_mapping_unit_id",
            _mutate(lambda d: d["sensor_mappings"][0].__setitem__("unit_id", 2)),
        ),
        (
            "zero_scale",
            _mutate(lambda d: d["sensor_mappings"][0].__setitem__("scale", 0.0)),
        ),
        (
            "bool_scale",
            _mutate(lambda d: d["sensor_mappings"][0].__setitem__("scale", True)),
        ),
        (
            "bad_byte_order",
            _mutate(lambda d: d["sensor_mappings"][0].__setitem__("byte_order", "middle")),
        ),
        (
            "bad_word_order",
            _mutate(lambda d: d["sensor_mappings"][2].__setitem__("word_order", "swap")),
        ),
        (
            "mismatched_sensor_id",
            _mutate(
                lambda d: d["sensor_mappings"][0].__setitem__(
                    "sensor_id", "00000000-0000-4000-8000-000000000999"
                )
            ),
        ),
        (
            "inconsistent_one_based_addr_zero",
            _mutate(
                lambda d: (
                    d.__setitem__("zero_based", False),
                    d["sensor_mappings"][1].__setitem__("register_address", 0),
                )
            ),
        ),
    ]

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            conn_id = (
                await client.post(
                    "/api/v1/cloud-connections/",
                    json={
                        "name": "PC1 Reject Test",
                        "base_url": "https://192.0.2.2",
                        "verify_tls": True,
                        "ca_cert_path": str(ca_cert),
                    },
                )
            ).json()["id"]

            dev_id = (
                await client.post(
                    "/api/v1/runtime/devices",
                    json={
                        "cloud_connection_id": conn_id,
                        "cloud_gateway_id": fixture["gateway_id"],
                        "cloud_device_id": fixture["device_id"],
                        "name": "Virtual Modbus 3D Printer",
                        "code": "VES-MB-3DP-01",
                        "northbound_protocol": "MQTT",
                        "southbound_protocol": "MODBUS",
                        "http_base_url": "https://192.0.2.2",
                        "ca_cert_path": str(ca_cert),
                        "verify_tls": True,
                        "device_api_key": "fixture-device-key-002",
                        "sensors": [
                            {
                                "cloud_sensor_id": item["sensor_id"],
                                "sensor_code": item["sensor_code"],
                                "name": item["sensor_name"],
                                "unit": item["unit"],
                            }
                            for item in fixture["sensor_mappings"]
                        ],
                    },
                )
            ).json()["device_id"]

            baseline_resp = await client.post(f"/api/v1/runtime/devices/{dev_id}/modbus/sync")
            assert baseline_resp.status_code == 200, baseline_resp.text
            baseline = baseline_resp.json()
            baseline_synced_at = baseline["last_synced_at"]

            for case_name, bad_payload in invalid_cases:
                sync_state["status_code"] = 200
                sync_state["payload"] = bad_payload
                resp = await client.post(f"/api/v1/runtime/devices/{dev_id}/modbus/sync")
                assert resp.status_code == 422, f"Expected 422 for {case_name}, got {resp.status_code}: {resp.text}"

                current = (await client.get(f"/api/v1/runtime/devices/{dev_id}/modbus")).json()
                assert current["sync_status"] == "VALIDATION_FAILED", case_name
                assert current["last_sync_error"], case_name
                assert current["last_synced_at"] == baseline_synced_at, case_name
                assert current["host"] == "192.0.2.10", case_name
                assert current["port"] == 502, case_name
                assert current["unit_id"] == 1, case_name
                assert current["poll_interval_sec"] == 5.0, case_name
                assert current["timeout_sec"] == 2.0, case_name
                assert current["config_source"] == "PC1_DEVICE_API", case_name
                assert len(current["register_mappings"]) == 4, case_name

            # HTTP 401 auth failure also preserves previous valid config and last_synced_at
            sync_state["status_code"] = 401
            auth_resp = await client.post(f"/api/v1/runtime/devices/{dev_id}/modbus/sync")
            assert auth_resp.status_code == 401
            after_auth = (await client.get(f"/api/v1/runtime/devices/{dev_id}/modbus")).json()
            assert after_auth["sync_status"] == "AUTH_FAILED"
            assert after_auth["last_synced_at"] == baseline_synced_at
            assert len(after_auth["register_mappings"]) == 4
