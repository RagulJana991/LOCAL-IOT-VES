"""Telemetry outbox, command history, scenarios, faults, test runs, and runtime logs ORM models."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, Enum, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.models.base import (
    Base,
    CommandStatus,
    DeliveryState,
    ProtocolType,
    TimestampMixin,
    UUIDPrimaryKeyMixin,
    utc_now,
)


class TelemetryOutbox(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Persistent store-and-forward telemetry queue (`telemetry_outbox`)."""

    __tablename__ = "telemetry_outbox"

    event_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    gateway_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("virtual_gateways.id", ondelete="CASCADE"), nullable=False, index=True
    )
    device_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("virtual_devices.id", ondelete="CASCADE"), nullable=False, index=True
    )
    sensor_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("virtual_sensors.id", ondelete="SET NULL"), nullable=True
    )
    sensor_code: Mapped[str] = mapped_column(String(64), nullable=False)
    value: Mapped[float] = mapped_column(Float, nullable=False)
    unit: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    sampled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    quality: Mapped[str] = mapped_column(String(32), default="GOOD", nullable=False)
    source_protocol: Mapped[ProtocolType] = mapped_column(Enum(ProtocolType), nullable=False)
    acquisition_source: Mapped[str] = mapped_column(
        String(32), default="SIMULATOR_DIRECT", nullable=False, index=True
    )
    acquisition_protocol: Mapped[str | None] = mapped_column(String(32), nullable=True)
    sequence: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    delivery_state: Mapped[DeliveryState] = mapped_column(
        Enum(DeliveryState), default=DeliveryState.BUFFERED, nullable=False, index=True
    )
    retry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    max_retries: Mapped[int] = mapped_column(Integer, default=5, nullable=False)
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    dead_letter: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    quarantined: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    quarantine_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    quarantined_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)


class CommandHistory(UUIDPrimaryKeyMixin, Base):
    """Command execution log and deduplication table (`command_history`)."""

    __tablename__ = "command_history"

    command_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    gateway_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("virtual_gateways.id", ondelete="SET NULL"), nullable=True, index=True
    )
    device_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("virtual_devices.id", ondelete="CASCADE"), nullable=False, index=True
    )
    command_name: Mapped[str] = mapped_column(String(64), nullable=False)
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    status: Mapped[CommandStatus] = mapped_column(
        Enum(CommandStatus), default=CommandStatus.RECEIVED, nullable=False
    )
    response_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    issued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class Scenario(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Saved simulation experiment definition (`scenarios`)."""

    __tablename__ = "scenarios"

    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    config_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="READY", nullable=False)


class FaultProfile(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Fault injection configuration (`fault_profiles`)."""

    __tablename__ = "fault_profiles"

    target_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    target_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    fault_type: Mapped[str] = mapped_column(String(64), nullable=False)
    parameters_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    duration_sec: Mapped[float | None] = mapped_column(Float, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class TestRun(UUIDPrimaryKeyMixin, Base):
    """Scenario / reliability test execution record (`test_runs`)."""

    __tablename__ = "test_runs"

    scenario_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("scenarios.id", ondelete="SET NULL"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False)
    summary_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class RuntimeLog(UUIDPrimaryKeyMixin, Base):
    """Persistent communication, audit, and diagnostic log (`runtime_logs`)."""

    __tablename__ = "runtime_logs"

    level: Mapped[str] = mapped_column(String(16), default="INFO", nullable=False, index=True)
    module: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    gateway_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    device_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False, index=True
    )
