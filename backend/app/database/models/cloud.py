"""Cloud connection, credential reference, and provisioning job ORM models."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, Enum, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.models.base import (
    Base,
    ConnectionState,
    ProvisioningStatus,
    TimestampMixin,
    UUIDPrimaryKeyMixin,
)


class CloudConnection(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """LocalIoTCloud server connection profile (`cloud_connections`)."""

    __tablename__ = "cloud_connections"

    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    base_url: Mapped[str] = mapped_column(String(512), nullable=False)
    api_prefix: Mapped[str] = mapped_column(String(64), default="/api/v1", nullable=False)
    mqtt_broker_host: Mapped[str | None] = mapped_column(String(255), nullable=True)
    mqtt_broker_port: Mapped[int] = mapped_column(Integer, default=8883, nullable=False)
    verify_tls: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    ca_cert_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    auth_mode: Mapped[str] = mapped_column(String(32), default="bearer", nullable=False)
    username: Mapped[str | None] = mapped_column(String(255), nullable=True)
    credential_ref_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    organization_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    tenant_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    project_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    connection_state: Mapped[ConnectionState] = mapped_column(
        Enum(ConnectionState), default=ConnectionState.DISCONNECTED, nullable=False
    )
    is_default: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    last_connected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    gateways: Mapped[list["VirtualGateway"]] = relationship(
        "VirtualGateway", back_populates="cloud_connection"
    )
    provisioning_jobs: Mapped[list["ProvisioningJob"]] = relationship(
        "ProvisioningJob", back_populates="cloud_connection", cascade="all, delete-orphan"
    )


class CredentialRef(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """OS keyring secret reference (`credential_refs`); never stores raw secrets."""

    __tablename__ = "credential_refs"

    entity_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    entity_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    credential_type: Mapped[str] = mapped_column(String(64), nullable=False)
    keyring_service: Mapped[str] = mapped_column(String(255), nullable=False)
    keyring_username: Mapped[str] = mapped_column(String(255), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ProvisioningJob(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Resumable virtual device/gateway provisioning job (`provisioning_jobs`)."""

    __tablename__ = "provisioning_jobs"

    cloud_connection_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("cloud_connections.id", ondelete="CASCADE"), nullable=False, index=True
    )
    method: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[ProvisioningStatus] = mapped_column(
        Enum(ProvisioningStatus), default=ProvisioningStatus.PENDING, nullable=False
    )
    current_step: Mapped[str | None] = mapped_column(String(120), nullable=True)
    completed_steps: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_steps: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    target_payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    result_payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    cloud_connection: Mapped["CloudConnection"] = relationship(
        "CloudConnection", back_populates="provisioning_jobs"
    )
