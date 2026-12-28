"""Pydantic schemas for Cloud Connection Manager APIs."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import AliasChoices, AnyHttpUrl, BaseModel, ConfigDict, Field

from app.database.models.base import ConnectionState


class CloudConnectionCreate(BaseModel):
    """Request payload to create a LocalIoTCloud server connection profile."""

    name: str = Field(..., min_length=1, max_length=120)
    base_url: AnyHttpUrl = Field(validation_alias=AliasChoices("base_url", "server_url"))
    api_prefix: str = Field(default="/api/v1", max_length=64)
    mqtt_broker_host: str | None = Field(default=None, max_length=255)
    mqtt_broker_port: int = Field(default=8883, ge=1, le=65535)
    verify_tls: bool = True
    ca_cert_path: str | None = Field(
        default=None,
        max_length=512,
        validation_alias=AliasChoices("ca_cert_path", "ca_file"),
    )
    auth_mode: str = Field(default="bearer", pattern="^(bearer|api_key|password)$")
    username: str | None = Field(
        default=None,
        max_length=255,
        validation_alias=AliasChoices("username", "email"),
    )
    secret: str | None = Field(default=None, repr=False)
    organization_id: str | None = Field(default=None, max_length=64)
    tenant_id: str | None = Field(default=None, max_length=64)
    project_id: str | None = Field(default=None, max_length=64)
    is_default: bool = False


class CloudConnectionUpdate(BaseModel):
    """Partial update payload for a connection profile."""

    name: str | None = Field(default=None, min_length=1, max_length=120)
    base_url: AnyHttpUrl | None = None
    api_prefix: str | None = Field(default=None, max_length=64)
    mqtt_broker_host: str | None = Field(default=None, max_length=255)
    mqtt_broker_port: int | None = Field(default=None, ge=1, le=65535)
    verify_tls: bool | None = None
    ca_cert_path: str | None = Field(default=None, max_length=512)
    auth_mode: str | None = Field(default=None, pattern="^(bearer|api_key|password)$")
    username: str | None = Field(default=None, max_length=255)
    secret: str | None = Field(default=None, repr=False)
    organization_id: str | None = Field(default=None, max_length=64)
    tenant_id: str | None = Field(default=None, max_length=64)
    project_id: str | None = Field(default=None, max_length=64)
    is_default: bool | None = None


class CloudConnectionRead(BaseModel):
    """Public representation of a cloud connection profile (never exposes secrets)."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    base_url: str
    api_prefix: str
    mqtt_broker_host: str | None
    mqtt_broker_port: int
    verify_tls: bool
    ca_cert_path: str | None
    auth_mode: str
    username: str | None
    has_secret: bool = False
    organization_id: str | None
    tenant_id: str | None
    project_id: str | None
    connection_state: ConnectionState
    is_default: bool
    last_connected_at: datetime | None
    last_error: str | None
    created_at: datetime
    updated_at: datetime


class CloudTestResult(BaseModel):
    """Result of probing LocalIoTCloud reachability and TLS verification."""

    connection_id: str
    reachable: bool
    tls_verified: bool
    authenticated: bool = False
    status_code: int | None = None
    latency_ms: float | None = None
    connection_state: ConnectionState
    detail: str


class CloudAuthRequest(BaseModel):
    """Operator authentication request against LocalIoTCloud."""

    email: str | None = None
    username: str | None = None
    password: str | None = Field(default=None, repr=False)
    token: str | None = Field(default=None, repr=False)
    refresh_token: str | None = Field(default=None, repr=False)
    login_path: str = Field(default="/auth/login", max_length=128)


class CloudAuthResult(BaseModel):
    """Outcome of operator authentication."""

    connection_id: str
    authenticated: bool
    connection_state: ConnectionState
    username: str | None = None
    detail: str


class CloudResourceItem(BaseModel):
    """Discovered cloud organization, tenant, or project summary."""

    id: str
    name: str
    code: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)


class CloudDiscoveryResult(BaseModel):
    """Accessible cloud resources discovered for a connection profile."""

    connection_id: str
    status: str = "success"
    error: str | None = None
    auth_required: bool = False
    organizations: list[CloudResourceItem] = Field(default_factory=list)
    tenants: list[CloudResourceItem] = Field(default_factory=list)
    projects: list[CloudResourceItem] = Field(default_factory=list)
    gateways: list[CloudResourceItem] = Field(default_factory=list)
    devices: list[CloudResourceItem] = Field(default_factory=list)
    sensors: list[CloudResourceItem] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
