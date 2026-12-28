"""Phase 5A integration tests for Modbus TCP industrial simulation, codec, and runtime."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import socket

import httpx
import pytest
from pydantic import ValidationError
from pymodbus.client import AsyncModbusTcpClient
from sqlalchemy import inspect, select, text

from app.core.config import Settings
from app.core.events import EventBus
from app.core.security import InMemorySecretStore, SecurityManager
from app.database.models import (
    AdminState,
    CloudConnection,
    ConnectionState,
    GatewayType,
    IndustrialDeviceProfile,
    ModbusRegisterMapping,
    OperatingState,
    ProtocolType,
    ProvisioningState,
    VirtualDevice,
    VirtualGateway,
    VirtualSensor,
)
from app.database.session import create_engine_and_sessionmaker, init_db
from app.main import create_app
from app.protocols.modbus.client import ModbusTcpClientAdapter
from app.protocols.modbus.codec import (
    DEFAULT_PRINTER_MODBUS_REGISTERS,
    ModbusRegisterSpec,
    decode_register_value,
    encode_register_value,
)
from app.protocols.modbus.server import VirtualModbusTcpServer
from app.simulation.hardware_models.printer_3d import Printer3DSimulator
from tests.conftest import MockCloudState, build_mock_http_factory
from tests.test_runtime_and_api import MockBrokerHub


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_modbus_codec_scaling_datatypes_and_readonly_validation() -> None:
    """Verify binary encoding/decoding, scaling, offsets, and read-only FC constraints."""
    spec_int16 = ModbusRegisterSpec(
        sensor_code="NOZZLE_TEMP",
        function_code=3,
        register_address=0,
        data_type="int16",
        scale=0.1,
        offset=0.0,
        unit="°C",
    )
    encoded_neg = encode_register_value(-25.4, spec_int16)
    assert len(encoded_neg) == 1
    assert decode_register_value(encoded_neg, spec_int16) == pytest.approx(-25.4, abs=0.15)

    spec_uint16 = ModbusRegisterSpec(
        sensor_code="POWER",
        function_code=4,
        register_address=2,
        data_type="uint16",
        scale=0.1,
        offset=5.0,
        unit="W",
    )
    encoded_power = encode_register_value(138.5, spec_uint16)
    assert decode_register_value(encoded_power, spec_uint16) == pytest.approx(138.5, abs=0.15)

    spec_float32 = ModbusRegisterSpec(
        sensor_code="CHAMBER_PRESSURE",
        function_code=4,
        register_address=10,
        data_type="float32",
        byte_order="big",
        word_order="little",
        scale=1.0,
        offset=0.0,
        unit="kPa",
    )
    assert spec_float32.register_count == 2
    encoded_f32 = encode_register_value(101.325, spec_float32)
    assert len(encoded_f32) == 2
    assert decode_register_value(encoded_f32, spec_float32) == pytest.approx(101.325, rel=1e-4)

    spec_int32 = ModbusRegisterSpec(
        sensor_code="COUNTER",
        function_code=3,
        register_address=12,
        data_type="int32",
        scale=0.01,
        offset=0.0,
    )
    encoded_i32 = encode_register_value(-1234.56, spec_int32)
    assert decode_register_value(encoded_i32, spec_int32) == pytest.approx(-1234.56, abs=0.02)

    # Write function codes (FC05/FC06/FC16) and zero scale must be rejected
    for bad_fc in (5, 6, 15, 16):
        with pytest.raises(ValidationError):
            ModbusRegisterSpec(
                sensor_code="NOZZLE_TEMP",
                function_code=bad_fc,
                register_address=0,
            )
    with pytest.raises(ValidationError):
        ModbusRegisterSpec(
            sensor_code="NOZZLE_TEMP",
            function_code=3,
            register_address=0,
            scale=0.0,
        )


async def test_real_modbus_tcp_socket_fc03_fc04_invalid_address_and_readonly_server() -> None:
    """Test real pymodbus TCP server & client sockets, external write block, and 0x02 exception."""
    sim = Printer3DSimulator(seed=42)
    sim.operating_state = OperatingState.PRINTING
    readings = sim.step()

    server = VirtualModbusTcpServer(
        host="127.0.0.1",
        port=0,
        unit_id=1,
        register_size=16,
        register_specs=[s.model_copy() for s in DEFAULT_PRINTER_MODBUS_REGISTERS],
    )
    await server.start()
    port = server.bound_port
    server.update_from_readings(readings)

    adapter = ModbusTcpClientAdapter(
        {
            "host": "127.0.0.1",
            "port": port,
            "unit_id": 1,
            "timeout_sec": 2.0,
            "gateway_id": "gw-local",
            "device_id": "dev-local",
            "register_mappings": [
                *[s.model_dump() for s in DEFAULT_PRINTER_MODBUS_REGISTERS],
                # Intentionally out-of-range address to trigger Modbus 0x02 IllegalDataAddress
                {
                    "sensor_code": "INVALID_SENSOR",
                    "function_code": 3,
                    "register_address": 99,
                    "register_count": 1,
                    "data_type": "int16",
                    "scale": 0.1,
                    "offset": 0.0,
                    "unit": "X",
                    "is_enabled": True,
                },
            ],
        }
    )

    try:
        await adapter.connect()
        assert adapter.is_connected() is True

        events = await adapter.acquire_readings()
        by_code = {ev.sensor_code: ev for ev in events}
        assert set(by_code.keys()) == {"NOZZLE_TEMP", "BED_TEMP", "POWER", "PRINT_PROGRESS"}
        assert by_code["NOZZLE_TEMP"].value == pytest.approx(readings["NOZZLE_TEMP"], abs=0.2)
        assert by_code["BED_TEMP"].value == pytest.approx(readings["BED_TEMP"], abs=0.2)
        assert by_code["POWER"].value == pytest.approx(readings["POWER"], abs=0.2)
        assert by_code["PRINT_PROGRESS"].value == pytest.approx(readings["PRINT_PROGRESS"], abs=0.2)

        health = await adapter.southbound_health()
        assert health.machine_connection_state == ConnectionState.CONNECTED
        assert health.read_count == 4
        assert health.error_count >= 1
        snap_by_code = {snap.sensor_code: snap for snap in health.registers}
        assert snap_by_code["INVALID_SENSOR"].error is not None
        assert "exception code 2" in snap_by_code["INVALID_SENSOR"].error.lower()

        # Verify external Modbus writes cannot alter simulated register store
        raw_client = AsyncModbusTcpClient("127.0.0.1", port=port, timeout=2.0)
        assert await raw_client.connect()
        try:
            await raw_client.write_register(0, 9999, slave=1)
        finally:
            raw_client.close()

        snap_after_write = server.get_register_snapshot()
        nozzle_entry = next(item for item in snap_after_write if item["sensor_code"] == "NOZZLE_TEMP")
        decoded_nozzle = decode_register_value(nozzle_entry["raw_registers"], DEFAULT_PRINTER_MODBUS_REGISTERS[0])
        assert decoded_nozzle == pytest.approx(readings["NOZZLE_TEMP"], abs=0.2)
    finally:
        await adapter.disconnect()
        await server.stop()


async def test_runtime_modbus_to_mqtt_e2e_disconnect_recovery_and_outbox(tmp_path) -> None:
    """Exercise full RuntimeManager + FastAPI Modbus->Outbox->MQTT flow, disconnects & recovery."""
    db_path = tmp_path / "phase5a_runtime.db"
    hub = MockBrokerHub()
    cloud_state = MockCloudState()
    secret_store = InMemorySecretStore()
    settings = Settings(
        ves_env="test",
        database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}",
        encryption_master_key="test-master-key",
        default_modbus_host="127.0.0.1",
        default_modbus_port=_free_tcp_port(),
    )
    modbus_port = settings.default_modbus_port
    app = create_app(
        settings=settings,
        secret_store=secret_store,
        http_client_factory=build_mock_http_factory(cloud_state),
        mqtt_client_factory=hub.factory,
    )

    transport = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            # Verify southbound registry descriptor is exposed before E2E verification
            sb_resp = await client.get("/api/v1/runtime/southbound/protocols")
            assert sb_resp.status_code == 200
            sb_list = sb_resp.json()
            modbus_desc = next(item for item in sb_list if item["protocol"] == "MODBUS")
            assert modbus_desc["implemented"] is True

            # Register a Modbus-backed 3D printer delivering northbound over MQTT
            reg_resp = await client.post(
                "/api/v1/runtime/devices",
                json={
                    "name": "Modbus Virtual Printer",
                    "code": "VES-MB-001",
                    "cloud_gateway_id": "gw-modbus-1",
                    "cloud_device_id": "dev-modbus-1",
                    "northbound_protocol": "MQTT",
                    "southbound_protocol": "MODBUS",
                    "modbus_host": "127.0.0.1",
                    "modbus_port": modbus_port,
                    "modbus_unit_id": 1,
                    "modbus_server_enabled": True,
                    "sampling_interval_sec": 1.0,
                    "seed": 77,
                    "mqtt_broker_host": "150.50.170.2",
                    "mqtt_broker_port": 8883,
                    "verify_tls": False,
                    "mqtt_password": hub.expected_password,
                },
            )
            assert reg_resp.status_code == 201, reg_resp.text
            dev_id = reg_resp.json()["device_id"]
            assert reg_resp.json()["southbound_protocol"] == "MODBUS"

            # Reject read_only=false attempts
            bad_cfg = await client.put(
                f"/api/v1/runtime/devices/{dev_id}/modbus",
                json={"read_only": False},
            )
            assert bad_cfg.status_code == 422

            # Start runtime -> Modbus TCP server + client + MQTT loop run
            start_resp = await client.post(f"/api/v1/runtime/devices/{dev_id}/start")
            assert start_resp.status_code == 200

            # Wait up to 4s for MQTT telemetry across all 4 sensors
            published_sensors: set[str] = set()
            for _ in range(40):
                telemetry_msgs = [
                    m for m in hub.published if m[0] == "localiot/v1/devices/dev-modbus-1/telemetry"
                ]
                published_sensors = {m[1]["sensor"] for m in telemetry_msgs}
                if {"NOZZLE_TEMP", "BED_TEMP", "POWER", "PRINT_PROGRESS"}.issubset(published_sensors):
                    break
                await asyncio.sleep(0.1)

            assert {"NOZZLE_TEMP", "BED_TEMP", "POWER", "PRINT_PROGRESS"}.issubset(published_sensors)

            # Health & Modbus profile show independent machine & cloud states both CONNECTED
            health_resp = await client.get(f"/api/v1/runtime/devices/{dev_id}/health")
            assert health_resp.status_code == 200
            health_data = health_resp.json()
            assert health_data["connection_state"] == "CONNECTED"
            assert health_data["machine_connection_state"] == "CONNECTED"
            assert health_data["southbound_protocol"] == "MODBUS"

            modbus_resp = await client.get(f"/api/v1/runtime/devices/{dev_id}/modbus")
            assert modbus_resp.status_code == 200
            modbus_data = modbus_resp.json()
            assert modbus_data["modbus_server_running"] is True
            assert modbus_data["read_count"] >= 4
            assert modbus_data["machine_connection_state"] == "CONNECTED"
            assert len(modbus_data["register_mappings"]) == 4

            # Verify dashboard renders Modbus UI controls
            dash_resp = await client.get("/dashboard")
            assert dash_resp.status_code == 200
            assert "Modbus TCP Industrial Simulation" in dash_resp.text

            # 1) Simulate external Modbus TCP machine going offline while MQTT stays CONNECTED:
            ext_port = _free_tcp_port()
            ext_server = VirtualModbusTcpServer(
                host="127.0.0.1",
                port=ext_port,
                unit_id=1,
                register_specs=[s.model_copy() for s in DEFAULT_PRINTER_MODBUS_REGISTERS],
            )
            await ext_server.start()
            ext_server.update_from_readings(
                {"NOZZLE_TEMP": 215.5, "BED_TEMP": 61.0, "POWER": 135.0, "PRINT_PROGRESS": 55.0}
            )
            try:
                cfg_ext = await client.put(
                    f"/api/v1/runtime/devices/{dev_id}/modbus",
                    json={
                        "host": "127.0.0.1",
                        "port": ext_port,
                        "server_enabled": False,
                    },
                )
                assert cfg_ext.status_code == 200

                # Wait for runner to actually connect and read ext_server's 215.5°C value
                ext_connected = False
                for _ in range(40):
                    m0 = (await client.get(f"/api/v1/runtime/devices/{dev_id}/modbus")).json()
                    nozzle0 = next(
                        r for r in m0["register_mappings"] if r["sensor_code"] == "NOZZLE_TEMP"
                    )
                    if (
                        m0["machine_connection_state"] == "CONNECTED"
                        and nozzle0["last_decoded_value"] is not None
                        and abs(nozzle0["last_decoded_value"] - 215.5) < 0.2
                    ):
                        ext_connected = True
                        break
                    await asyncio.sleep(0.1)
                assert ext_connected is True

                # Now kill the external machine while MQTT stays online
                await ext_server.stop()
                for _ in range(40):
                    h_drop = (await client.get(f"/api/v1/runtime/devices/{dev_id}/health")).json()
                    if h_drop["machine_connection_state"] == "UNREACHABLE":
                        break
                    await asyncio.sleep(0.1)
                assert h_drop["connection_state"] == "CONNECTED"
                assert h_drop["machine_connection_state"] == "UNREACHABLE"

                # 2) External Modbus server comes back online -> runner auto-reconnects
                await ext_server.start()
                ext_server.update_from_readings(
                    {"NOZZLE_TEMP": 218.0, "BED_TEMP": 62.0, "POWER": 140.0, "PRINT_PROGRESS": 60.0}
                )
                recovered_data = None
                last_m = None
                for _ in range(50):
                    m = (await client.get(f"/api/v1/runtime/devices/{dev_id}/modbus")).json()
                    last_m = m
                    if m["machine_connection_state"] == "CONNECTED" and m["reconnect_count"] >= 1:
                        recovered_data = m
                        break
                    await asyncio.sleep(0.15)
                assert recovered_data is not None, f"last_m={last_m}"
                assert recovered_data["machine_connection_state"] == "CONNECTED"
                assert recovered_data["reconnect_count"] >= 1

                # 3) Drop MQTT broker while Modbus machine stays online -> readings buffer in outbox
                hub.drop_all()
                published_before_drop = len(hub.published)
                await asyncio.sleep(1.5)

                telem_during_mqtt_drop = (
                    await client.get(f"/api/v1/runtime/devices/{dev_id}/telemetry")
                ).json()
                assert telem_during_mqtt_drop["outbox"]["queue_depth"] > 0
                health_during_mqtt_drop = (
                    await client.get(f"/api/v1/runtime/devices/{dev_id}/health")
                ).json()
                assert health_during_mqtt_drop["machine_connection_state"] == "CONNECTED"
                assert health_during_mqtt_drop["connection_state"] != "CONNECTED"

                # Bring MQTT broker back -> buffered Modbus readings drain to PC1
                hub.online = True
                for _ in range(40):
                    if len(hub.published) > published_before_drop:
                        break
                    await asyncio.sleep(0.15)
                assert len(hub.published) > published_before_drop
            finally:
                await ext_server.stop()

            stop_resp = await client.post(f"/api/v1/runtime/devices/{dev_id}/stop")
            assert stop_resp.status_code == 200
            assert stop_resp.json()["runtime_status"] == "STOPPED"


async def test_additive_phase5a_migration_preserves_existing_records(tmp_path) -> None:
    """Verify additive Phase 5A migration creates industrial tables without touching existing rows."""
    db_path = tmp_path / "upgrade_check.db"
    engine, session_factory = create_engine_and_sessionmaker(
        f"sqlite+aiosqlite:///{db_path.as_posix()}"
    )
    try:
        await init_db(engine)
        async with session_factory() as session:
            cloud = CloudConnection(
                name="preserved-cloud",
                base_url="https://150.50.170.2",
                verify_tls=True,
            )
            session.add(cloud)
            await session.flush()
            gw = VirtualGateway(
                cloud_connection_id=cloud.id,
                name="Preserved GW",
                code="GW-PRES",
                gateway_type=GatewayType.MQTT,
                northbound_protocol=ProtocolType.MQTT,
                admin_state=AdminState.ACTIVE,
                connection_state=ConnectionState.CONNECTED,
                provisioning_state=ProvisioningState.PROVISIONED,
            )
            session.add(gw)
            await session.flush()
            dev = VirtualDevice(
                gateway_id=gw.id,
                name="Preserved Printer",
                code="PRN-PRES",
                device_type="printer_3d",
                source_protocol=ProtocolType.MQTT,
                connection_state=ConnectionState.CONNECTED,
            )
            session.add(dev)
            await session.flush()
            session.add(
                VirtualSensor(
                    device_id=dev.id,
                    sensor_code="NOZZLE_TEMP",
                    name="Nozzle Temp",
                    unit="°C",
                    source_protocol=ProtocolType.MQTT,
                )
            )
            await session.commit()

        # Simulate a pre-Phase-5A database by dropping only the two new Phase 5A tables
        async with engine.begin() as conn:
            await conn.execute(text("DROP TABLE IF EXISTS modbus_register_mappings"))
            await conn.execute(text("DROP TABLE IF EXISTS industrial_device_profiles"))

        # Re-run additive init_db migration
        await init_db(engine)

        async with engine.connect() as conn:
            tables = await conn.run_sync(lambda sc: set(inspect(sc).get_table_names()))
        assert "industrial_device_profiles" in tables
        assert "modbus_register_mappings" in tables

        async with session_factory() as session:
            preserved = (
                await session.execute(select(VirtualDevice).where(VirtualDevice.code == "PRN-PRES"))
            ).scalar_one_or_none()
            assert preserved is not None
            assert preserved.name == "Preserved Printer"
    finally:
        await engine.dispose()
