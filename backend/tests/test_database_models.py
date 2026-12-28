"""Tests for SQLite schema creation, lifecycle enums, and relational constraints."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest
from sqlalchemy import inspect, select
from sqlalchemy.exc import IntegrityError

from app.database.models import (
    AdminState,
    CloudConnection,
    CommandHistory,
    CommandStatus,
    ConnectionState,
    DeliveryState,
    GatewayType,
    ProtocolType,
    ProvisioningState,
    TelemetryOutbox,
    VirtualDevice,
    VirtualGateway,
    VirtualSensor,
)
from app.database.session import create_engine_and_sessionmaker, init_db


EXPECTED_TABLES = {
    "cloud_connections",
    "credential_refs",
    "provisioning_jobs",
    "hardware_templates",
    "virtual_gateways",
    "virtual_devices",
    "hardware_components",
    "virtual_sensors",
    "virtual_actuators",
    "protocol_profiles",
    "telemetry_outbox",
    "command_history",
    "scenarios",
    "fault_profiles",
    "test_runs",
    "runtime_logs",
}


async def test_all_sixteen_tables_created(tmp_path) -> None:
    db_path = tmp_path / "schema_check.db"
    engine, _ = create_engine_and_sessionmaker(f"sqlite+aiosqlite:///{db_path.as_posix()}")
    try:
        await init_db(engine)
        async with engine.connect() as conn:
            table_names = await conn.run_sync(lambda sync_conn: set(inspect(sync_conn).get_table_names()))
        assert EXPECTED_TABLES.issubset(table_names)
    finally:
        await engine.dispose()


async def test_gateway_device_sensor_and_outbox_persistence(tmp_path) -> None:
    db_path = tmp_path / "models_check.db"
    engine, session_factory = create_engine_and_sessionmaker(
        f"sqlite+aiosqlite:///{db_path.as_posix()}"
    )
    try:
        await init_db(engine)
        async with session_factory() as session:
            cloud = CloudConnection(
                name="lab-cloud",
                base_url="https://cloud.local:8443",
                verify_tls=True,
            )
            session.add(cloud)
            await session.flush()

            gw = VirtualGateway(
                cloud_connection_id=cloud.id,
                name="Virtual ESP32 Gateway",
                code="GW-001",
                gateway_type=GatewayType.MODBUS,
                northbound_protocol=ProtocolType.MQTT,
                southbound_protocols_json=["MODBUS"],
                admin_state=AdminState.ACTIVE,
                connection_state=ConnectionState.OFFLINE_BUFFERING,
                provisioning_state=ProvisioningState.UNPROVISIONED,
            )
            session.add(gw)
            await session.flush()

            dev = VirtualDevice(
                gateway_id=gw.id,
                name="Line PLC 1",
                code="PLC-001",
                device_type="plc",
                source_protocol=ProtocolType.MODBUS,
            )
            session.add(dev)
            await session.flush()

            sensor = VirtualSensor(
                device_id=dev.id,
                sensor_code="TEMP",
                name="Motor Temperature",
                unit="celsius",
                source_protocol=ProtocolType.MODBUS,
            )
            session.add(sensor)
            await session.flush()

            outbox_item = TelemetryOutbox(
                event_id="evt-001",
                gateway_id=gw.id,
                device_id=dev.id,
                sensor_id=sensor.id,
                sensor_code="TEMP",
                value=32.5,
                unit="celsius",
                sampled_at=datetime.now(timezone.utc),
                source_protocol=ProtocolType.MODBUS,
                sequence=1,
                payload_json={"sensor": "TEMP", "value": 32.5},
                delivery_state=DeliveryState.BUFFERED,
            )
            session.add(outbox_item)
            await session.commit()

        async with session_factory() as session:
            fetched_gw = (
                await session.execute(select(VirtualGateway).where(VirtualGateway.code == "GW-001"))
            ).scalar_one()
            assert fetched_gw.admin_state == AdminState.ACTIVE
            assert fetched_gw.connection_state == ConnectionState.OFFLINE_BUFFERING
            assert fetched_gw.provisioning_state == ProvisioningState.UNPROVISIONED
            assert fetched_gw.northbound_protocol == ProtocolType.MQTT
            assert fetched_gw.southbound_protocols_json == ["MODBUS"]
    finally:
        await engine.dispose()


async def test_command_history_deduplication_constraint(tmp_path) -> None:
    db_path = tmp_path / "cmd_dedup.db"
    engine, session_factory = create_engine_and_sessionmaker(
        f"sqlite+aiosqlite:///{db_path.as_posix()}"
    )
    try:
        await init_db(engine)
        async with session_factory() as session:
            gw = VirtualGateway(name="GW", code="GW-CMD")
            session.add(gw)
            await session.flush()
            dev = VirtualDevice(gateway_id=gw.id, name="Motor", code="MOT-1")
            session.add(dev)
            await session.flush()

            session.add(
                CommandHistory(
                    command_id="cmd-unique-1",
                    gateway_id=gw.id,
                    device_id=dev.id,
                    command_name="START_MOTOR",
                    status=CommandStatus.EXECUTED,
                )
            )
            await session.commit()

            session.add(
                CommandHistory(
                    command_id="cmd-unique-1",
                    gateway_id=gw.id,
                    device_id=dev.id,
                    command_name="START_MOTOR",
                    status=CommandStatus.RECEIVED,
                )
            )
            with pytest.raises(IntegrityError):
                await session.commit()
    finally:
        await engine.dispose()
