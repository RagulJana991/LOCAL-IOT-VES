"""Regression tests for the dispatch-time Modbus provenance guard and unverified outbox quarantine."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib
import json
from typing import Any

import pytest
from sqlalchemy import select

from app.core.config import Settings
from app.core.events import EventBus
from app.core.security import InMemorySecretStore, SecurityManager
from app.database.models.base import (
    AcquisitionSource,
    ConnectionState,
    DeliveryState,
    GatewayType,
    ProtocolDirection,
    ProtocolType,
    ProvisioningState,
    RuntimeStatus,
)
from app.database.models.edge import (
    IndustrialDeviceProfile,
    SimulationRuntime,
    VirtualDevice,
    VirtualGateway,
)
from app.database.models.operations import RuntimeLog, TelemetryOutbox
from app.database.session import create_engine_and_sessionmaker, init_db
from app.protocols.base import (
    AdapterStatus,
    BaseProtocolAdapter,
    ProtocolCapability,
    PublishResult,
    UnifiedTelemetryEvent,
)
from app.runtime.manager import DeviceRuntimeRunner, RuntimeManager
from app.runtime.outbox import TelemetryOutboxStore, validate_modbus_provenance

_mig_5a2 = importlib.import_module("migrations.003_quarantine_unverified_industrial_outbox")


class _RecordingAdapter(BaseProtocolAdapter):
    """Minimal connected northbound adapter recording all published raw telemetry payloads."""

    protocol = ProtocolType.MQTT
    direction = ProtocolDirection.NORTHBOUND

    def __init__(self, *, fail_auth_until: int = 0) -> None:
        super().__init__({})
        self._status = AdapterStatus.CONNECTED
        self.published: list[tuple[str, dict[str, Any]]] = []
        self._fail_auth_until = fail_auth_until
        self._attempts = 0

    def capabilities(self) -> frozenset[ProtocolCapability]:
        return frozenset({ProtocolCapability.TELEMETRY_PUBLISH})

    async def connect(self) -> None:
        self._status = AdapterStatus.CONNECTED

    async def disconnect(self) -> None:
        self._status = AdapterStatus.DISCONNECTED

    async def publish_raw_telemetry(
        self,
        device_id: str,
        payload: dict[str, Any],
    ) -> PublishResult:
        self._attempts += 1
        if self._attempts <= self._fail_auth_until:
            self._auth_failed = True
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.BUFFERED,
                protocol_ack=False,
                auth_error=True,
                error="MQTT authentication failed: Not authorized",
            )
        self._auth_failed = False
        self.published.append((device_id, payload))
        return PublishResult(
            accepted=True,
            delivery_state=DeliveryState.ACCEPTED,
            protocol_ack=True,
        )


def _make_manager(session_factory, settings: Settings) -> RuntimeManager:
    return RuntimeManager(
        session_factory=session_factory,
        security_manager=SecurityManager(InMemorySecretStore()),
        event_bus=EventBus(),
        settings=settings,
    )


async def test_dispatch_time_guard_quarantines_unverified_and_flushes_genuine_modbus(tmp_path) -> None:
    db_path = tmp_path / "guard_modbus.db"
    engine, session_factory = create_engine_and_sessionmaker(f"sqlite+aiosqlite:///{db_path.as_posix()}")
    settings = Settings(env="test", database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}", log_level="WARNING")
    manager = _make_manager(session_factory, settings)

    try:
        await init_db(engine)
        base_ts = datetime(2026, 12, 18, 8, 24, 14, tzinfo=timezone.utc)

        async with session_factory() as session:
            gw = VirtualGateway(
                name="GW",
                code="GW-GUARD-1",
                gateway_type=GatewayType.MQTT,
                northbound_protocol=ProtocolType.MQTT,
                provisioning_state=ProvisioningState.PROVISIONED,
            )
            session.add(gw)
            await session.flush()

            dev = VirtualDevice(
                id="e3f56c0b-2300-4d8e-b10c-d9f23773e303",
                gateway_id=gw.id,
                cloud_device_id="e3f56c0b-2300-4d8e-b10c-d9f23773e303",
                name="Modbus Printer",
                code="VES-MB-GUARD",
                device_type="printer_3d",
                source_protocol=ProtocolType.MODBUS,
            )
            session.add(dev)
            await session.flush()

            session.add(IndustrialDeviceProfile(device_id=dev.id))
            rt = SimulationRuntime(device_id=dev.id, runtime_status=RuntimeStatus.STOPPED)
            session.add(rt)
            await session.flush()

            # Insert unverified rows directly (bypassing migration 003 to test runtime guard)
            unverified_specs = [
                ("evt-sim-null", "NOZZLE_TEMP", 89.5, "SIMULATOR_DIRECT", None, {}),
                ("evt-sim-proto", "BED_TEMP", 41.7, "SIMULATOR_DIRECT", "SIMULATOR", {}),
                ("evt-diag", "POWER", 130.58, "DIAGNOSTIC_ONLY", "MODBUS", {}),
                ("evt-unknown", "PRINT_PROGRESS", 10.0, "UNKNOWN_SOURCE", "MODBUS", {}),
                ("evt-wrong-proto", "NOZZLE_TEMP", 120.0, "MODBUS_TCP", "HTTP", {}),
                ("evt-null-proto", "BED_TEMP", 50.0, "MODBUS_TCP", None, {}),
                (
                    "evt-payload-mismatch",
                    "POWER",
                    150.0,
                    "MODBUS_TCP",
                    "MODBUS",
                    {"acquisition_source": "SIMULATOR_DIRECT"},
                ),
            ]
            for idx, (eid, code, val, src, proto, extra) in enumerate(unverified_specs, start=1):
                ts = base_ts + timedelta(seconds=idx)
                payload = {"sensor": code, "value": val, "timestamp": ts.isoformat().replace("+00:00", "Z"), **extra}
                session.add(
                    TelemetryOutbox(
                        event_id=eid,
                        gateway_id=gw.id,
                        device_id=dev.id,
                        sensor_code=code,
                        value=val,
                        unit="°C",
                        sampled_at=ts,
                        source_protocol=ProtocolType.MQTT,
                        acquisition_source=src,
                        acquisition_protocol=proto,
                        sequence=idx,
                        payload_json=payload,
                        delivery_state=DeliveryState.BUFFERED,
                    )
                )

            # Insert genuine MODBUS_TCP rows
            genuine_ts_1 = datetime(2026, 12, 24, 8, 33, 51, 200970, tzinfo=timezone.utc)
            genuine_ts_2 = datetime(2026, 12, 24, 8, 33, 56, 500123, tzinfo=timezone.utc)
            for idx, (eid, code, val, ts) in enumerate(
                [
                    ("evt-mb-1", "NOZZLE_TEMP", 210.1, genuine_ts_1),
                    ("evt-mb-2", "POWER", 138.95, genuine_ts_2),
                ],
                start=10,
            ):
                session.add(
                    TelemetryOutbox(
                        event_id=eid,
                        gateway_id=gw.id,
                        device_id=dev.id,
                        sensor_code=code,
                        value=val,
                        unit="W" if code == "POWER" else "°C",
                        sampled_at=ts,
                        source_protocol=ProtocolType.MQTT,
                        acquisition_source=AcquisitionSource.MODBUS_TCP.value,
                        acquisition_protocol=ProtocolType.MODBUS.value,
                        sequence=idx,
                        payload_json={
                            "sensor": code,
                            "value": val,
                            "timestamp": ts.isoformat().replace("+00:00", "Z"),
                        },
                        delivery_state=DeliveryState.BUFFERED,
                    )
                )
            await session.commit()

        adapter = _RecordingAdapter()
        runner = DeviceRuntimeRunner(device_id="e3f56c0b-2300-4d8e-b10c-d9f23773e303", manager=manager)
        runner.adapter = adapter
        runner.protocol = ProtocolType.MQTT
        runner.southbound_protocol = ProtocolType.MODBUS

        async with session_factory() as session:
            device, runtime = await manager._load_device_and_runtime(session, runner.device_id)
            await manager._drain_outbox(runner, session, device, runtime)
            await session.commit()

        # Only the 2 genuine MODBUS_TCP rows were flushed, with exact original timestamps
        assert len(adapter.published) == 2
        assert [p[1]["event_id"] for p in adapter.published] == ["evt-mb-1", "evt-mb-2"]
        assert adapter.published[0][1]["timestamp"] == "2026-12-24T08:33:51.200970Z"
        assert adapter.published[1][1]["timestamp"] == "2026-12-24T08:33:56.500123Z"
        assert adapter.published[0][1]["value"] == 210.1
        assert adapter.published[1][1]["value"] == 138.95

        # All 7 unverified rows are quarantined with preserved original timestamps, values, and provenance
        async with session_factory() as session:
            remaining = list((await session.execute(select(TelemetryOutbox))).scalars().all())
            assert len(remaining) == 7
            assert {r.event_id for r in remaining} == {s[0] for s in unverified_specs}
            by_eid = {r.event_id: r for r in remaining}
            for eid, code, val, src, proto, _extra in unverified_specs:
                row = by_eid[eid]
                assert row.quarantined is True
                assert row.quarantined_at is not None
                assert row.quarantine_reason and "provenance guard" in row.quarantine_reason.lower()
                assert row.sensor_code == code
                assert row.value == val
                assert row.acquisition_source == src
                assert row.acquisition_protocol == proto
                assert row.delivery_state == DeliveryState.BUFFERED

            logs = list(
                (
                    await session.execute(
                        select(RuntimeLog).where(
                            RuntimeLog.event_type == "OUTBOX_PROVENANCE_QUARANTINED"
                        )
                    )
                )
                .scalars()
                .all()
            )
            assert len(logs) == 7
            assert {l.details_json["event_id"] for l in logs} == {s[0] for s in unverified_specs}
    finally:
        await engine.dispose()


async def test_guard_does_not_starve_genuine_rows_behind_many_unverified_rows(tmp_path) -> None:
    db_path = tmp_path / "guard_no_starve.db"
    engine, session_factory = create_engine_and_sessionmaker(f"sqlite+aiosqlite:///{db_path.as_posix()}")
    settings = Settings(env="test", database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}", log_level="WARNING")
    manager = _make_manager(session_factory, settings)

    try:
        await init_db(engine)
        base_ts = datetime(2026, 12, 18, 8, 0, 0, tzinfo=timezone.utc)

        async with session_factory() as session:
            gw = VirtualGateway(name="GW", code="GW-STARVE")
            session.add(gw)
            await session.flush()
            dev = VirtualDevice(
                id="dev-starve",
                gateway_id=gw.id,
                cloud_device_id="dev-starve",
                name="Modbus Starve",
                code="VES-MB-STARVE",
                source_protocol=ProtocolType.MODBUS,
            )
            session.add(dev)
            await session.flush()
            session.add(IndustrialDeviceProfile(device_id=dev.id))
            session.add(SimulationRuntime(device_id=dev.id, runtime_status=RuntimeStatus.STOPPED))
            await session.flush()

            # 60 unverified rows (> batch limit 50) older than 3 genuine rows
            for idx in range(1, 61):
                ts = base_ts + timedelta(seconds=idx)
                session.add(
                    TelemetryOutbox(
                        event_id=f"unv-{idx}",
                        gateway_id=gw.id,
                        device_id=dev.id,
                        sensor_code="NOZZLE_TEMP",
                        value=100.0 + idx,
                        unit="°C",
                        sampled_at=ts,
                        source_protocol=ProtocolType.MQTT,
                        acquisition_source="SIMULATOR_DIRECT",
                        acquisition_protocol=None,
                        sequence=idx,
                        payload_json={"sensor": "NOZZLE_TEMP", "value": 100.0 + idx, "timestamp": ts.isoformat().replace("+00:00", "Z")},
                        delivery_state=DeliveryState.BUFFERED,
                    )
                )
            for idx in range(61, 64):
                ts = base_ts + timedelta(seconds=idx)
                session.add(
                    TelemetryOutbox(
                        event_id=f"mb-{idx}",
                        gateway_id=gw.id,
                        device_id=dev.id,
                        sensor_code="NOZZLE_TEMP",
                        value=200.0 + idx,
                        unit="°C",
                        sampled_at=ts,
                        source_protocol=ProtocolType.MQTT,
                        acquisition_source=AcquisitionSource.MODBUS_TCP.value,
                        acquisition_protocol=ProtocolType.MODBUS.value,
                        sequence=idx,
                        payload_json={"sensor": "NOZZLE_TEMP", "value": 200.0 + idx, "timestamp": ts.isoformat().replace("+00:00", "Z")},
                        delivery_state=DeliveryState.BUFFERED,
                    )
                )
            await session.commit()

        adapter = _RecordingAdapter()
        runner = DeviceRuntimeRunner(device_id="dev-starve", manager=manager)
        runner.adapter = adapter
        runner.protocol = ProtocolType.MQTT
        runner.southbound_protocol = ProtocolType.MODBUS

        async with session_factory() as session:
            device, runtime = await manager._load_device_and_runtime(session, runner.device_id)
            await manager._drain_outbox(runner, session, device, runtime)
            await session.commit()

        assert [p[1]["event_id"] for p in adapter.published] == ["mb-61", "mb-62", "mb-63"]
        async with session_factory() as session:
            metrics = await TelemetryOutboxStore().get_metrics(session, "dev-starve")
            assert metrics.queue_depth == 0
            assert metrics.quarantined_count == 60
    finally:
        await engine.dispose()


async def test_guard_does_not_affect_direct_protocol_virtual_devices(tmp_path) -> None:
    db_path = tmp_path / "guard_direct.db"
    engine, session_factory = create_engine_and_sessionmaker(f"sqlite+aiosqlite:///{db_path.as_posix()}")
    settings = Settings(env="test", database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}", log_level="WARNING")
    manager = _make_manager(session_factory, settings)

    try:
        await init_db(engine)
        ts = datetime(2026, 12, 24, 8, 0, 0, tzinfo=timezone.utc)
        direct_protocols = [
            ("dev-mqtt", ProtocolType.MQTT),
            ("dev-http", ProtocolType.HTTP),
            ("dev-ws", ProtocolType.WEBSOCKET),
            ("dev-coap", ProtocolType.COAP),
        ]

        async with session_factory() as session:
            gw = VirtualGateway(name="GW-DIR", code="GW-DIR")
            session.add(gw)
            await session.flush()

            for dev_id, proto in direct_protocols:
                dev = VirtualDevice(
                    id=dev_id,
                    gateway_id=gw.id,
                    cloud_device_id=dev_id,
                    name=f"Direct {proto.value}",
                    code=f"VES-{proto.value}",
                    source_protocol=proto,
                    metadata_json={"northbound_protocol": proto.value},
                )
                session.add(dev)
                await session.flush()
                rt = SimulationRuntime(device_id=dev.id, runtime_status=RuntimeStatus.STOPPED)
                session.add(rt)
                await session.flush()
                session.add(
                    TelemetryOutbox(
                        event_id=f"evt-{dev_id}",
                        gateway_id=gw.id,
                        device_id=dev.id,
                        sensor_code="NOZZLE_TEMP",
                        value=205.0,
                        unit="°C",
                        sampled_at=ts,
                        source_protocol=proto,
                        acquisition_source=AcquisitionSource.SIMULATOR_DIRECT.value,
                        acquisition_protocol=None,
                        sequence=1,
                        payload_json={"sensor": "NOZZLE_TEMP", "value": 205.0, "timestamp": ts.isoformat().replace("+00:00", "Z")},
                        delivery_state=DeliveryState.BUFFERED,
                    )
                )
            await session.commit()

        # Running migration 003 via init_db must NOT quarantine direct-protocol devices
        await init_db(engine)

        for dev_id, proto in direct_protocols:
            adapter = _RecordingAdapter()
            adapter.protocol = proto
            runner = DeviceRuntimeRunner(device_id=dev_id, manager=manager)
            runner.adapter = adapter
            runner.protocol = proto
            runner.southbound_protocol = None

            async with session_factory() as session:
                device, runtime = await manager._load_device_and_runtime(session, dev_id)
                await manager._drain_outbox(runner, session, device, runtime)
                await session.commit()

            assert len(adapter.published) == 1
            assert adapter.published[0][1]["event_id"] == f"evt-{dev_id}"
            assert adapter.published[0][1]["value"] == 205.0
            async with session_factory() as session:
                metrics = await TelemetryOutboxStore().get_metrics(session, dev_id)
                assert metrics.queue_depth == 0
                assert metrics.quarantined_count == 0
    finally:
        await engine.dispose()


async def test_migration_003_quarantines_post_profile_unverified_rows_idempotently(tmp_path) -> None:
    db_path = tmp_path / "mig003.db"
    engine, session_factory = create_engine_and_sessionmaker(f"sqlite+aiosqlite:///{db_path.as_posix()}")

    try:
        await init_db(engine)
        profile_ts = datetime(2026, 12, 18, 8, 5, 22, tzinfo=timezone.utc)
        post_profile_unverified_ts = datetime(2026, 12, 18, 8, 24, 14, tzinfo=timezone.utc)
        modbus_ts = datetime(2026, 12, 24, 8, 33, 51, tzinfo=timezone.utc)

        async with session_factory() as session:
            gw = VirtualGateway(name="GW", code="GW-M3")
            session.add(gw)
            await session.flush()

            mb_dev = VirtualDevice(
                id="e3f56c0b-2300-4d8e-b10c-d9f23773e303",
                gateway_id=gw.id,
                cloud_device_id="e3f56c0b-2300-4d8e-b10c-d9f23773e303",
                name="Modbus Printer",
                code="VES-MB-3DP-01",
                source_protocol=ProtocolType.MODBUS,
            )
            direct_dev = VirtualDevice(
                id="direct-mqtt-1",
                gateway_id=gw.id,
                cloud_device_id="direct-mqtt-1",
                name="Direct MQTT Printer",
                code="VES-MQTT-01",
                source_protocol=ProtocolType.MQTT,
            )
            session.add_all([mb_dev, direct_dev])
            await session.flush()

            session.add(IndustrialDeviceProfile(device_id=mb_dev.id, created_at=profile_ts, updated_at=profile_ts))
            session.add_all(
                [
                    TelemetryOutbox(
                        event_id="post-unv-1",
                        gateway_id=gw.id,
                        device_id=mb_dev.id,
                        sensor_code="NOZZLE_TEMP",
                        value=89.5,
                        unit="°C",
                        sampled_at=post_profile_unverified_ts,
                        source_protocol=ProtocolType.MQTT,
                        acquisition_source="SIMULATOR_DIRECT",
                        acquisition_protocol=None,
                        sequence=5,
                        payload_json={"sensor": "NOZZLE_TEMP", "value": 89.5, "timestamp": "2026-12-18T08:24:14Z"},
                        delivery_state=DeliveryState.BUFFERED,
                    ),
                    TelemetryOutbox(
                        event_id="genuine-mb-1",
                        gateway_id=gw.id,
                        device_id=mb_dev.id,
                        sensor_code="NOZZLE_TEMP",
                        value=210.1,
                        unit="°C",
                        sampled_at=modbus_ts,
                        source_protocol=ProtocolType.MQTT,
                        acquisition_source="MODBUS_TCP",
                        acquisition_protocol="MODBUS",
                        sequence=37,
                        payload_json={"sensor": "NOZZLE_TEMP", "value": 210.1, "timestamp": "2026-12-24T08:33:51Z"},
                        delivery_state=DeliveryState.BUFFERED,
                    ),
                    TelemetryOutbox(
                        event_id="direct-ok-1",
                        gateway_id=gw.id,
                        device_id=direct_dev.id,
                        sensor_code="NOZZLE_TEMP",
                        value=200.0,
                        unit="°C",
                        sampled_at=post_profile_unverified_ts,
                        source_protocol=ProtocolType.MQTT,
                        acquisition_source="SIMULATOR_DIRECT",
                        acquisition_protocol=None,
                        sequence=1,
                        payload_json={"sensor": "NOZZLE_TEMP", "value": 200.0, "timestamp": "2026-12-18T08:24:14Z"},
                        delivery_state=DeliveryState.BUFFERED,
                    ),
                ]
            )
            await session.commit()

        # Run migration twice to verify idempotency
        await init_db(engine)
        await init_db(engine)

        async with session_factory() as session:
            rows = {
                r.event_id: r
                for r in (await session.execute(select(TelemetryOutbox))).scalars().all()
            }
            assert rows["post-unv-1"].quarantined is True
            assert rows["post-unv-1"].acquisition_protocol is None  # Preserved truthfully
            assert rows["post-unv-1"].value == 89.5
            assert rows["genuine-mb-1"].quarantined is False
            assert rows["direct-ok-1"].quarantined is False

            logs = list(
                (
                    await session.execute(
                        select(RuntimeLog).where(
                            RuntimeLog.event_type == _mig_5a2.UNVERIFIED_INDUSTRIAL_EVENT_TYPE
                        )
                    )
                )
                .scalars()
                .all()
            )
            assert len(logs) == 1
            assert logs[0].details_json["event_ids"] == ["post-unv-1"]
    finally:
        await engine.dispose()


async def test_auth_failure_retains_genuine_rows_then_recovery_delivers_without_duplication(
    tmp_path,
) -> None:
    db_path = tmp_path / "guard_recovery.db"
    engine, session_factory = create_engine_and_sessionmaker(f"sqlite+aiosqlite:///{db_path.as_posix()}")
    settings = Settings(env="test", database_url=f"sqlite+aiosqlite:///{db_path.as_posix()}", log_level="WARNING")
    manager = _make_manager(session_factory, settings)

    try:
        await init_db(engine)
        t0 = datetime(2026, 12, 24, 8, 33, 51, 200970, tzinfo=timezone.utc)

        async with session_factory() as session:
            gw = VirtualGateway(name="GW-REC", code="GW-REC")
            session.add(gw)
            await session.flush()
            dev = VirtualDevice(
                id="dev-rec",
                gateway_id=gw.id,
                cloud_device_id="dev-rec",
                name="Modbus Rec",
                code="VES-MB-REC",
                source_protocol=ProtocolType.MODBUS,
            )
            session.add(dev)
            await session.flush()
            session.add(IndustrialDeviceProfile(device_id=dev.id))
            session.add(SimulationRuntime(device_id=dev.id, runtime_status=RuntimeStatus.STOPPED))
            await session.flush()

            for i in range(3):
                ts = t0 + timedelta(seconds=i * 5)
                session.add(
                    TelemetryOutbox(
                        event_id=f"mb-rec-{i}",
                        gateway_id=gw.id,
                        device_id=dev.id,
                        sensor_code="NOZZLE_TEMP",
                        value=210.0 + i,
                        unit="°C",
                        sampled_at=ts,
                        source_protocol=ProtocolType.MQTT,
                        acquisition_source=AcquisitionSource.MODBUS_TCP.value,
                        acquisition_protocol=ProtocolType.MODBUS.value,
                        sequence=i + 1,
                        payload_json={
                            "sensor": "NOZZLE_TEMP",
                            "value": 210.0 + i,
                            "timestamp": ts.isoformat().replace("+00:00", "Z"),
                        },
                        delivery_state=DeliveryState.BUFFERED,
                    )
                )
            await session.commit()

        adapter = _RecordingAdapter(fail_auth_until=1)
        runner = DeviceRuntimeRunner(device_id="dev-rec", manager=manager)
        runner.adapter = adapter
        runner.protocol = ProtocolType.MQTT
        runner.southbound_protocol = ProtocolType.MODBUS

        # Attempt 1: auth failure retains all 3 genuine rows
        async with session_factory() as session:
            device, runtime = await manager._load_device_and_runtime(session, "dev-rec")
            await manager._drain_outbox(runner, session, device, runtime)
            await session.commit()
            assert device.connection_state == ConnectionState.AUTH_FAILED
            assert (await TelemetryOutboxStore().get_metrics(session, "dev-rec")).queue_depth == 3
            assert adapter.published == []

        # Attempt 2: after credential recovery, all 3 deliver with original timestamps & no duplicates
        async with session_factory() as session:
            device, runtime = await manager._load_device_and_runtime(session, "dev-rec")
            await manager._drain_outbox(runner, session, device, runtime)
            await session.commit()
            assert (await TelemetryOutboxStore().get_metrics(session, "dev-rec")).queue_depth == 0
            assert runtime.published_count == 3

        assert [p[1]["event_id"] for p in adapter.published] == ["mb-rec-0", "mb-rec-1", "mb-rec-2"]
        assert len({p[1]["event_id"] for p in adapter.published}) == 3
        assert adapter.published[0][1]["timestamp"] == "2026-12-24T08:33:51.200970Z"
        assert adapter.published[1][1]["timestamp"] == "2026-12-24T08:33:56.200970Z"
        assert adapter.published[2][1]["timestamp"] == "2026-12-24T08:34:01.200970Z"

        # Attempt 3: draining again produces zero duplicate deliveries
        async with session_factory() as session:
            device, runtime = await manager._load_device_and_runtime(session, "dev-rec")
            await manager._drain_outbox(runner, session, device, runtime)
            await session.commit()
        assert len(adapter.published) == 3
    finally:
        await engine.dispose()
