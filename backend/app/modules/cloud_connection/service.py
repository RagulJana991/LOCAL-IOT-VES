"""Business logic for managing LocalIoTCloud connections, TLS verification, and discovery."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import logging
import ssl
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.events import EventBus, SimulatorEvent
from app.core.security import SecurityManager
from app.database.models.base import ConnectionState
from app.database.models.cloud import CloudConnection, CredentialRef
from app.database.models.operations import RuntimeLog
from app.modules.cloud_connection.client import (
    CloudClientAuthError,
    CloudClientConnectionError,
    CloudClientError,
    CloudClientRefreshRejectedError,
    CloudClientResponseError,
    CloudTokens,
    HttpClientFactory,
    LocalIoTCloudClient,
    default_http_client_factory,
    extract_token_expiry,
)
from app.modules.cloud_connection.schemas import (
    CloudAuthRequest,
    CloudAuthResult,
    CloudConnectionCreate,
    CloudConnectionRead,
    CloudConnectionUpdate,
    CloudDiscoveryResult,
    CloudResourceItem,
    CloudTestResult,
)


logger = logging.getLogger(__name__)


class CloudConnectionError(Exception):
    """Base error raised by CloudConnectionService."""


class CloudConnectionNotFoundError(CloudConnectionError):
    """Raised when a requested cloud connection profile does not exist."""


class CloudConnectionConflictError(CloudConnectionError):
    """Raised when a cloud connection name conflicts with an existing profile."""


class CloudConnectionValidationError(CloudConnectionError):
    """Raised on invalid CA certificate path or configuration."""


@dataclass(slots=True)
class CachedCloudTokens:
    """In-process latest token state for single-flight coordination."""

    access_token: str | None = None
    refresh_token: str | None = None
    expires_at: datetime | None = None
    auth_required: bool = False


class CloudAuthCoordinator:
    """Coordinates per-connection refresh locks and fresh token state across requests."""

    def __init__(self) -> None:
        self._locks: dict[str, asyncio.Lock] = {}
        self._import_locks: dict[str, asyncio.Lock] = {}
        self._tokens: dict[str, CachedCloudTokens] = {}

    def get_lock(self, connection_id: str) -> asyncio.Lock:
        lock = self._locks.get(connection_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[connection_id] = lock
        return lock

    def get_import_lock(self, connection_id: str) -> asyncio.Lock:
        lock = self._import_locks.get(connection_id)
        if lock is None:
            lock = asyncio.Lock()
            self._import_locks[connection_id] = lock
        return lock

    def get_cached(self, connection_id: str) -> CachedCloudTokens | None:
        return self._tokens.get(connection_id)

    def set_tokens(
        self,
        connection_id: str,
        *,
        access_token: str | None,
        refresh_token: str | None,
        expires_at: datetime | None,
    ) -> None:
        self._tokens[connection_id] = CachedCloudTokens(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_at=expires_at,
            auth_required=False,
        )

    def mark_auth_required(self, connection_id: str) -> None:
        self._tokens[connection_id] = CachedCloudTokens(
            access_token=None,
            refresh_token=None,
            expires_at=None,
            auth_required=True,
        )

    def clear(self, connection_id: str) -> None:
        self._tokens.pop(connection_id, None)


class CloudConnectionService:
    """Manages LocalIoTCloud connection profiles, authentication, and discovery."""

    def __init__(
        self,
        session: AsyncSession,
        security_manager: SecurityManager,
        event_bus: EventBus,
        timeout_seconds: float = 10.0,
        http_client_factory: HttpClientFactory | None = None,
        auth_coordinator: CloudAuthCoordinator | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
    ) -> None:
        self._session = session
        self._security = security_manager
        self._events = event_bus
        self._timeout = timeout_seconds
        self._http_client_factory = http_client_factory or default_http_client_factory
        self._auth_coordinator = auth_coordinator or CloudAuthCoordinator()
        self._session_factory = session_factory

    @staticmethod
    def _to_read_model(conn: CloudConnection) -> CloudConnectionRead:
        return CloudConnectionRead(
            id=conn.id,
            name=conn.name,
            base_url=conn.base_url,
            api_prefix=conn.api_prefix,
            mqtt_broker_host=conn.mqtt_broker_host,
            mqtt_broker_port=conn.mqtt_broker_port,
            verify_tls=conn.verify_tls,
            ca_cert_path=conn.ca_cert_path,
            auth_mode=conn.auth_mode,
            username=conn.username,
            has_secret=bool(conn.credential_ref_id),
            organization_id=conn.organization_id,
            tenant_id=conn.tenant_id,
            project_id=conn.project_id,
            connection_state=conn.connection_state,
            is_default=conn.is_default,
            last_connected_at=conn.last_connected_at,
            last_error=conn.last_error,
            created_at=conn.created_at,
            updated_at=conn.updated_at,
        )

    @staticmethod
    def _normalize_base_url(base_url: str) -> str:
        return base_url.rstrip("/")

    @staticmethod
    def _normalize_api_prefix(api_prefix: str) -> str:
        cleaned = "/" + api_prefix.strip("/")
        return "" if cleaned == "/" else cleaned

    def _resolve_tls_verify(self, conn: CloudConnection) -> bool | str:
        if not conn.verify_tls:
            return False
        if conn.ca_cert_path:
            try:
                resolved = self._security.validate_ca_cert_path(conn.ca_cert_path)
            except FileNotFoundError as exc:
                raise CloudConnectionValidationError(str(exc)) from exc
            return str(resolved)
        return True

    async def _clear_default_flag(self, exclude_id: str | None = None) -> None:
        stmt = update(CloudConnection).values(is_default=False)
        if exclude_id is not None:
            stmt = stmt.where(CloudConnection.id != exclude_id)
        await self._session.execute(stmt)

    async def _store_connection_secret_in_session(
        self,
        session: AsyncSession,
        conn: CloudConnection,
        secret: str,
        credential_type: str = "cloud_token",
        expires_at: datetime | None = None,
    ) -> CredentialRef:
        service, username, fingerprint = self._security.store_secret(
            entity_type="cloud_connection",
            entity_id=conn.id,
            credential_type=credential_type,
            secret=secret,
        )
        resolved_expiry = (
            expires_at
            if expires_at is not None
            else (None if credential_type == "api_key" else extract_token_expiry(secret))
        )
        if conn.credential_ref_id:
            existing = await session.get(CredentialRef, conn.credential_ref_id)
            if existing is not None:
                if existing.keyring_service != service or existing.keyring_username != username:
                    self._security.remove_secret(existing.keyring_service, existing.keyring_username)
                existing.keyring_service = service
                existing.keyring_username = username
                existing.fingerprint = fingerprint
                existing.credential_type = credential_type
                existing.expires_at = resolved_expiry
                existing.rotated_at = datetime.now(timezone.utc)
                await session.flush()
                return existing

        ref = CredentialRef(
            entity_type="cloud_connection",
            entity_id=conn.id,
            credential_type=credential_type,
            keyring_service=service,
            keyring_username=username,
            fingerprint=fingerprint,
            expires_at=resolved_expiry,
        )
        session.add(ref)
        await session.flush()
        conn.credential_ref_id = ref.id
        return ref

    async def _store_connection_secret(
        self,
        conn: CloudConnection,
        secret: str,
        credential_type: str = "cloud_token",
        expires_at: datetime | None = None,
    ) -> CredentialRef:
        return await self._store_connection_secret_in_session(
            self._session,
            conn,
            secret,
            credential_type=credential_type,
            expires_at=expires_at,
        )

    async def _store_refresh_token_in_session(
        self,
        session: AsyncSession,
        conn: CloudConnection,
        refresh_token: str,
    ) -> None:
        service, username, fingerprint = self._security.store_secret(
            entity_type="cloud_connection",
            entity_id=conn.id,
            credential_type="refresh_token",
            secret=refresh_token,
        )
        existing = (
            await session.execute(
                select(CredentialRef)
                .where(
                    CredentialRef.entity_type == "cloud_connection",
                    CredentialRef.entity_id == conn.id,
                    CredentialRef.credential_type == "refresh_token",
                )
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if existing is not None:
            existing.keyring_service = service
            existing.keyring_username = username
            existing.fingerprint = fingerprint
            existing.rotated_at = datetime.now(timezone.utc)
        else:
            session.add(
                CredentialRef(
                    entity_type="cloud_connection",
                    entity_id=conn.id,
                    credential_type="refresh_token",
                    keyring_service=service,
                    keyring_username=username,
                    fingerprint=fingerprint,
                )
            )
        await session.flush()

    async def _clear_refresh_token_in_session(self, session: AsyncSession, conn_id: str) -> None:
        refresh_service = self._security.build_service_name("cloud_connection", "refresh_token")
        self._security.remove_secret(refresh_service, conn_id)
        await session.execute(
            delete(CredentialRef).where(
                CredentialRef.entity_type == "cloud_connection",
                CredentialRef.entity_id == conn_id,
                CredentialRef.credential_type == "refresh_token",
            )
        )

    async def _clear_all_tokens_in_session(self, session: AsyncSession, conn: CloudConnection) -> None:
        if conn.credential_ref_id:
            ref = await session.get(CredentialRef, conn.credential_ref_id)
            if ref is not None:
                self._security.remove_secret(ref.keyring_service, ref.keyring_username)
                await session.delete(ref)
            conn.credential_ref_id = None
        for cred_type in ("bearer_token", "cloud_token", "refresh_token"):
            svc = self._security.build_service_name("cloud_connection", cred_type)
            self._security.remove_secret(svc, conn.id)
        await session.execute(
            delete(CredentialRef).where(
                CredentialRef.entity_type == "cloud_connection",
                CredentialRef.entity_id == conn.id,
            )
        )

    async def _get_secret(self, conn: CloudConnection) -> str | None:
        if not conn.credential_ref_id:
            return None
        ref = await self._session.get(CredentialRef, conn.credential_ref_id)
        if ref is None:
            return None
        return self._security.retrieve_secret(ref.keyring_service, ref.keyring_username)

    def _store_refresh_token(self, conn: CloudConnection, refresh_token: str) -> None:
        self._security.store_secret(
            entity_type="cloud_connection",
            entity_id=conn.id,
            credential_type="refresh_token",
            secret=refresh_token,
        )

    def _get_refresh_token(self, conn: CloudConnection) -> str | None:
        service = self._security.build_service_name("cloud_connection", "refresh_token")
        return self._security.retrieve_secret(service, conn.id)

    async def _load_token_bundle_from_session(
        self,
        session: AsyncSession,
        connection_id: str,
    ) -> tuple[str | None, str | None, datetime | None]:
        cached = self._auth_coordinator.get_cached(connection_id)
        if cached is not None:
            if cached.auth_required:
                return None, None, None
            return cached.access_token, cached.refresh_token, cached.expires_at

        conn = (
            await session.execute(
                select(CloudConnection)
                .where(CloudConnection.id == connection_id)
                .execution_options(populate_existing=True)
            )
        ).scalar_one_or_none()
        if conn is None:
            return None, None, None

        access_token: str | None = None
        expires_at: datetime | None = None
        if conn.credential_ref_id:
            ref = (
                await session.execute(
                    select(CredentialRef)
                    .where(CredentialRef.id == conn.credential_ref_id)
                    .execution_options(populate_existing=True)
                )
            ).scalar_one_or_none()
            if ref is not None:
                access_token = self._security.retrieve_secret(
                    ref.keyring_service, ref.keyring_username
                )
                expires_at = ref.expires_at
        if expires_at is None and access_token and conn.auth_mode != "api_key":
            expires_at = extract_token_expiry(access_token)
        refresh_token = self._get_refresh_token(conn)
        self._auth_coordinator.set_tokens(
            connection_id,
            access_token=access_token,
            refresh_token=refresh_token,
            expires_at=expires_at,
        )
        return access_token, refresh_token, expires_at

    async def _load_latest_tokens(
        self, connection_id: str
    ) -> tuple[str | None, str | None, datetime | None]:
        cached = self._auth_coordinator.get_cached(connection_id)
        if cached is not None:
            if cached.auth_required:
                return None, None, None
            return cached.access_token, cached.refresh_token, cached.expires_at
        if self._session_factory is not None:
            async with self._session_factory() as session:
                return await self._load_token_bundle_from_session(session, connection_id)
        return await self._load_token_bundle_from_session(self._session, connection_id)

    async def persist_tokens(self, connection_id: str, tokens: CloudTokens) -> None:
        """Persist refreshed/rotated tokens immediately to SecretStore, cache, and DB."""
        self._auth_coordinator.set_tokens(
            connection_id,
            access_token=tokens.access_token,
            refresh_token=tokens.refresh_token,
            expires_at=tokens.expires_at,
        )

        async def _apply(session: AsyncSession) -> None:
            conn = (
                await session.execute(
                    select(CloudConnection)
                    .where(CloudConnection.id == connection_id)
                    .execution_options(populate_existing=True)
                )
            ).scalar_one_or_none()
            if conn is None:
                return
            await self._store_connection_secret_in_session(
                session,
                conn,
                tokens.access_token,
                credential_type="bearer_token",
                expires_at=tokens.expires_at,
            )
            if tokens.refresh_token:
                await self._store_refresh_token_in_session(session, conn, tokens.refresh_token)
            conn.connection_state = ConnectionState.CONNECTED
            conn.last_connected_at = datetime.now(timezone.utc)
            conn.last_error = None
            session.add(
                RuntimeLog(
                    level="INFO",
                    module="cloud_connection",
                    event_type="CLOUD_TOKEN_REFRESHED",
                    message=f"Refreshed session token for connection '{conn.name}'",
                    details_json=self._security.redact_dict({"connection_id": conn.id}),
                )
            )
            await session.commit()

        if self._session_factory is not None:
            async with self._session_factory() as persist_session:
                await _apply(persist_session)
        else:
            await _apply(self._session)

    async def handle_refresh_rejected(self, connection_id: str, reason: str) -> None:
        """Clear stale tokens and transition connection state to AUTH_REQUIRED."""
        self._auth_coordinator.mark_auth_required(connection_id)

        async def _apply(session: AsyncSession) -> None:
            conn = (
                await session.execute(
                    select(CloudConnection)
                    .where(CloudConnection.id == connection_id)
                    .execution_options(populate_existing=True)
                )
            ).scalar_one_or_none()
            if conn is None:
                return
            await self._clear_all_tokens_in_session(session, conn)
            conn.connection_state = ConnectionState.AUTH_REQUIRED
            conn.last_error = reason
            session.add(
                RuntimeLog(
                    level="WARNING",
                    module="cloud_connection",
                    event_type="CLOUD_AUTH_REQUIRED",
                    message=reason,
                    details_json=self._security.redact_dict({"connection_id": conn.id}),
                )
            )
            await session.commit()

        if self._session_factory is not None:
            async with self._session_factory() as persist_session:
                await _apply(persist_session)
        else:
            await _apply(self._session)

        await self._events.publish(
            SimulatorEvent(
                event_type="cloud.connection.auth_required",
                source="cloud_connection",
                payload={"connection_id": connection_id, "reason": reason},
            )
        )

    def _build_client(
        self,
        conn: CloudConnection,
        *,
        access_token: str | None = None,
        refresh_token: str | None = None,
        access_token_expires_at: datetime | None = None,
        coordinate_refresh: bool = False,
    ) -> LocalIoTCloudClient:
        verify = self._resolve_tls_verify(conn)
        if coordinate_refresh:
            return LocalIoTCloudClient(
                base_url=conn.base_url,
                api_prefix=conn.api_prefix,
                verify_tls=verify,
                timeout_seconds=self._timeout,
                auth_mode=conn.auth_mode,
                access_token=access_token,
                refresh_token=refresh_token,
                access_token_expires_at=access_token_expires_at,
                http_client_factory=self._http_client_factory,
                refresh_lock=self._auth_coordinator.get_lock(conn.id),
                token_loader=lambda: self._load_latest_tokens(conn.id),
                on_tokens_refreshed=lambda tokens: self.persist_tokens(conn.id, tokens),
                on_refresh_rejected=lambda reason: self.handle_refresh_rejected(conn.id, reason),
            )
        return LocalIoTCloudClient(
            base_url=conn.base_url,
            api_prefix=conn.api_prefix,
            verify_tls=verify,
            timeout_seconds=self._timeout,
            auth_mode=conn.auth_mode,
            access_token=access_token,
            refresh_token=refresh_token,
            access_token_expires_at=access_token_expires_at,
            http_client_factory=self._http_client_factory,
        )

    async def build_managed_client(self, conn: CloudConnection) -> LocalIoTCloudClient:
        """Build a LocalIoTCloudClient wired with single-flight refresh and token persistence."""
        access_token, refresh_token, expires_at = await self._load_token_bundle_from_session(
            self._session, conn.id
        )
        return self._build_client(
            conn,
            access_token=access_token,
            refresh_token=refresh_token,
            access_token_expires_at=expires_at,
            coordinate_refresh=True,
        )

    async def _record_audit_log(
        self,
        event_type: str,
        message: str,
        level: str = "INFO",
        details: dict[str, Any] | None = None,
    ) -> None:
        log_row = RuntimeLog(
            level=level,
            module="cloud_connection",
            event_type=event_type,
            message=message,
            details_json=self._security.redact_dict(details or {}),
        )
        self._session.add(log_row)

    async def list_connections(self) -> list[CloudConnectionRead]:
        stmt = select(CloudConnection).order_by(CloudConnection.created_at.asc())
        result = await self._session.execute(stmt)
        return [self._to_read_model(item) for item in result.scalars().all()]

    async def get_connection_model(self, connection_id: str) -> CloudConnection:
        conn = await self._session.get(CloudConnection, connection_id)
        if conn is None:
            raise CloudConnectionNotFoundError(f"Cloud connection {connection_id} not found")
        return conn

    async def get_connection(self, connection_id: str) -> CloudConnectionRead:
        conn = await self.get_connection_model(connection_id)
        return self._to_read_model(conn)

    async def create_connection(self, payload: CloudConnectionCreate) -> CloudConnectionRead:
        dup_stmt = select(CloudConnection).where(CloudConnection.name == payload.name)
        if (await self._session.execute(dup_stmt)).scalar_one_or_none() is not None:
            raise CloudConnectionConflictError(
                f"Cloud connection with name '{payload.name}' already exists"
            )

        if payload.ca_cert_path:
            try:
                self._security.validate_ca_cert_path(payload.ca_cert_path)
            except FileNotFoundError as exc:
                raise CloudConnectionValidationError(str(exc)) from exc

        if payload.is_default:
            await self._clear_default_flag()

        normalized_base = self._normalize_base_url(str(payload.base_url))
        parsed = urlparse(normalized_base)
        mqtt_host = payload.mqtt_broker_host or parsed.hostname

        conn = CloudConnection(
            name=payload.name,
            base_url=normalized_base,
            api_prefix=self._normalize_api_prefix(payload.api_prefix),
            mqtt_broker_host=mqtt_host,
            mqtt_broker_port=payload.mqtt_broker_port,
            verify_tls=payload.verify_tls,
            ca_cert_path=payload.ca_cert_path,
            auth_mode=payload.auth_mode,
            username=payload.username,
            organization_id=payload.organization_id,
            tenant_id=payload.tenant_id,
            project_id=payload.project_id,
            is_default=payload.is_default,
        )
        self._session.add(conn)
        await self._session.flush()

        if payload.secret:
            await self._store_connection_secret(conn, payload.secret)
            self._auth_coordinator.set_tokens(
                conn.id,
                access_token=payload.secret,
                refresh_token=None,
                expires_at=None if conn.auth_mode == "api_key" else extract_token_expiry(payload.secret),
            )

        await self._record_audit_log(
            event_type="CLOUD_CONNECTION_CREATED",
            message=f"Created cloud connection profile '{conn.name}'",
            details={"connection_id": conn.id, "base_url": conn.base_url},
        )
        await self._session.commit()
        await self._session.refresh(conn)

        await self._events.publish(
            SimulatorEvent(
                event_type="cloud.connection.created",
                source="cloud_connection",
                payload={"connection_id": conn.id, "name": conn.name},
            )
        )
        return self._to_read_model(conn)

    async def update_connection(
        self,
        connection_id: str,
        payload: CloudConnectionUpdate,
    ) -> CloudConnectionRead:
        conn = await self.get_connection_model(connection_id)

        if payload.name and payload.name != conn.name:
            dup_stmt = select(CloudConnection).where(CloudConnection.name == payload.name)
            if (await self._session.execute(dup_stmt)).scalar_one_or_none() is not None:
                raise CloudConnectionConflictError(
                    f"Cloud connection with name '{payload.name}' already exists"
                )
            conn.name = payload.name

        if payload.ca_cert_path:
            try:
                self._security.validate_ca_cert_path(payload.ca_cert_path)
            except FileNotFoundError as exc:
                raise CloudConnectionValidationError(str(exc)) from exc

        if payload.is_default:
            await self._clear_default_flag(exclude_id=conn.id)

        update_fields = payload.model_dump(exclude_unset=True, exclude={"secret", "name"})
        if "base_url" in update_fields and update_fields["base_url"] is not None:
            update_fields["base_url"] = self._normalize_base_url(str(update_fields["base_url"]))
        if "api_prefix" in update_fields and update_fields["api_prefix"] is not None:
            update_fields["api_prefix"] = self._normalize_api_prefix(update_fields["api_prefix"])

        for field_name, value in update_fields.items():
            setattr(conn, field_name, value)

        if payload.secret:
            await self._store_connection_secret(conn, payload.secret)
            if conn.auth_mode == "api_key":
                await self._clear_refresh_token_in_session(self._session, conn.id)
                self._auth_coordinator.set_tokens(
                    conn.id,
                    access_token=payload.secret,
                    refresh_token=None,
                    expires_at=None,
                )
            else:
                self._auth_coordinator.set_tokens(
                    conn.id,
                    access_token=payload.secret,
                    refresh_token=self._get_refresh_token(conn),
                    expires_at=extract_token_expiry(payload.secret),
                )

        await self._record_audit_log(
            event_type="CLOUD_CONNECTION_UPDATED",
            message=f"Updated cloud connection profile '{conn.name}'",
            details={"connection_id": conn.id},
        )
        await self._session.commit()
        await self._session.refresh(conn)
        return self._to_read_model(conn)

    async def delete_connection(self, connection_id: str) -> None:
        conn = await self.get_connection_model(connection_id)
        name = conn.name
        await self._clear_all_tokens_in_session(self._session, conn)
        self._auth_coordinator.clear(conn.id)
        await self._session.delete(conn)
        await self._record_audit_log(
            event_type="CLOUD_CONNECTION_DELETED",
            message=f"Deleted cloud connection profile '{name}'",
            details={"connection_id": connection_id},
        )
        await self._session.commit()

    async def test_connection(
        self,
        connection_id: str,
        *,
        verify_auth: bool = False,
    ) -> CloudTestResult:
        conn = await self.get_connection_model(connection_id)
        cloud_client = await self.build_managed_client(conn)
        has_token = bool(cloud_client.access_token or cloud_client.refresh_token)

        started = time.perf_counter()
        reachable = False
        tls_verified = bool(conn.verify_tls)
        authenticated = False
        status_code: int | None = None
        detail = ""

        try:
            async with cloud_client:
                response = await cloud_client.probe_health()
                latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
                status_code = response.status_code
                if response.status_code in (401, 403):
                    reachable = True
                    conn.connection_state = ConnectionState.AUTH_FAILED
                    conn.last_error = f"HTTP {response.status_code} authentication failure"
                    detail = conn.last_error
                elif response.status_code < 500:
                    reachable = True
                    if verify_auth:
                        try:
                            await cloud_client.get_current_user()
                            authenticated = True
                            if self._session_factory is not None:
                                await self._session.refresh(conn)
                            conn.connection_state = ConnectionState.CONNECTED
                            conn.last_connected_at = datetime.now(timezone.utc)
                            conn.last_error = None
                            detail = (
                                f"Connected and authenticated to {conn.base_url} "
                                f"(HTTP {response.status_code})"
                            )
                        except CloudClientRefreshRejectedError as exc:
                            if self._session_factory is not None:
                                await self._session.refresh(conn)
                            conn.connection_state = ConnectionState.AUTH_REQUIRED
                            conn.last_error = str(exc)
                            detail = str(exc)
                        except CloudClientAuthError as exc:
                            conn.connection_state = ConnectionState.AUTH_FAILED
                            conn.last_error = str(exc)
                            detail = str(exc)
                    elif conn.connection_state == ConnectionState.AUTH_REQUIRED and not has_token:
                        authenticated = False
                        detail = conn.last_error or "Reauthentication required"
                    else:
                        authenticated = has_token
                        conn.connection_state = ConnectionState.CONNECTED
                        conn.last_connected_at = datetime.now(timezone.utc)
                        conn.last_error = None
                        detail = f"Connected to {conn.base_url}/health (HTTP {response.status_code})"
                else:
                    conn.connection_state = ConnectionState.ERROR
                    conn.last_error = f"Server returned HTTP {response.status_code}"
                    detail = conn.last_error
        except CloudClientConnectionError as exc:
            latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
            cause = exc.__cause__
            tls_verified = False if isinstance(getattr(cause, "__cause__", None), ssl.SSLError) else bool(conn.verify_tls)
            conn.connection_state = ConnectionState.UNREACHABLE
            conn.last_error = str(exc)
            detail = str(exc)
        except CloudClientError as exc:
            latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
            conn.connection_state = ConnectionState.ERROR
            conn.last_error = str(exc)
            detail = str(exc)

        await self._record_audit_log(
            event_type="CLOUD_CONNECTION_TESTED",
            message=detail,
            level="INFO" if reachable else "WARNING",
            details={"connection_id": conn.id, "state": conn.connection_state.value},
        )
        await self._session.commit()

        await self._events.publish(
            SimulatorEvent(
                event_type="cloud.connection.tested",
                source="cloud_connection",
                payload={
                    "connection_id": conn.id,
                    "reachable": reachable,
                    "connection_state": conn.connection_state.value,
                },
            )
        )
        return CloudTestResult(
            connection_id=conn.id,
            reachable=reachable,
            tls_verified=tls_verified,
            authenticated=authenticated,
            status_code=status_code,
            latency_ms=latency_ms,
            connection_state=conn.connection_state,
            detail=detail,
        )

    async def authenticate(
        self,
        connection_id: str,
        payload: CloudAuthRequest,
    ) -> CloudAuthResult:
        conn = await self.get_connection_model(connection_id)
        principal = payload.email or payload.username or conn.username

        if payload.token:
            expires_at = extract_token_expiry(payload.token)
            await self._store_connection_secret(
                conn,
                payload.token,
                credential_type="bearer_token",
                expires_at=expires_at,
            )
            if payload.refresh_token:
                await self._store_refresh_token_in_session(
                    self._session, conn, payload.refresh_token
                )
            else:
                await self._clear_refresh_token_in_session(self._session, conn.id)
            self._auth_coordinator.set_tokens(
                conn.id,
                access_token=payload.token,
                refresh_token=payload.refresh_token,
                expires_at=expires_at,
            )
            if principal:
                conn.username = principal
            conn.connection_state = ConnectionState.CONNECTED
            conn.last_connected_at = datetime.now(timezone.utc)
            conn.last_error = None
            await self._record_audit_log(
                event_type="CLOUD_AUTH_TOKEN_STORED",
                message=f"Stored operator token for connection '{conn.name}'",
                details={"connection_id": conn.id},
            )
            await self._session.commit()
            return CloudAuthResult(
                connection_id=conn.id,
                authenticated=True,
                connection_state=conn.connection_state,
                username=conn.username,
                detail="Operator token persisted in credential store",
            )

        password = payload.password
        if not principal or not password:
            raise CloudConnectionValidationError(
                "Either an operator token or email/username and password are required"
            )

        cloud_client = self._build_client(conn)
        try:
            async with cloud_client:
                tokens = await cloud_client.login(
                    email=principal,
                    password=password,
                    login_path=payload.login_path,
                )
        except CloudClientConnectionError as exc:
            conn.connection_state = ConnectionState.UNREACHABLE
            conn.last_error = str(exc)
            await self._session.commit()
            return CloudAuthResult(
                connection_id=conn.id,
                authenticated=False,
                connection_state=conn.connection_state,
                username=principal,
                detail=f"Authentication request failed: {exc}",
            )
        except CloudClientAuthError as exc:
            conn.connection_state = ConnectionState.AUTH_FAILED
            conn.last_error = str(exc)
            await self._record_audit_log(
                event_type="CLOUD_AUTH_FAILED",
                message=conn.last_error,
                level="WARNING",
                details={"connection_id": conn.id, "username": principal},
            )
            await self._session.commit()
            return CloudAuthResult(
                connection_id=conn.id,
                authenticated=False,
                connection_state=conn.connection_state,
                username=principal,
                detail=conn.last_error,
            )
        except CloudClientResponseError as exc:
            conn.connection_state = (
                ConnectionState.AUTH_FAILED
                if exc.status_code is not None and exc.status_code >= 400
                else ConnectionState.ERROR
            )
            conn.last_error = str(exc)
            await self._session.commit()
            return CloudAuthResult(
                connection_id=conn.id,
                authenticated=False,
                connection_state=conn.connection_state,
                username=principal,
                detail=conn.last_error,
            )

        conn.username = principal
        await self._store_connection_secret(
            conn,
            tokens.access_token,
            credential_type="bearer_token",
            expires_at=tokens.expires_at,
        )
        if tokens.refresh_token:
            await self._store_refresh_token_in_session(
                self._session, conn, tokens.refresh_token
            )
        else:
            await self._clear_refresh_token_in_session(self._session, conn.id)
        self._auth_coordinator.set_tokens(
            conn.id,
            access_token=tokens.access_token,
            refresh_token=tokens.refresh_token,
            expires_at=tokens.expires_at,
        )
        conn.connection_state = ConnectionState.CONNECTED
        conn.last_connected_at = datetime.now(timezone.utc)
        conn.last_error = None
        await self._record_audit_log(
            event_type="CLOUD_AUTH_SUCCEEDED",
            message=f"Authenticated operator '{principal}' on '{conn.name}'",
            details={"connection_id": conn.id, "username": principal},
        )
        await self._session.commit()
        return CloudAuthResult(
            connection_id=conn.id,
            authenticated=True,
            connection_state=conn.connection_state,
            username=principal,
            detail="Authenticated with LocalIoTCloud and stored token in credential store",
        )

    @staticmethod
    def _parse_resource_list(raw_payload: Any) -> list[CloudResourceItem]:
        items: list[Any]
        if isinstance(raw_payload, list):
            items = raw_payload
        elif isinstance(raw_payload, dict):
            items = raw_payload.get("items") or raw_payload.get("data") or raw_payload.get("results") or []
        else:
            items = []

        parsed: list[CloudResourceItem] = []
        for entry in items:
            if not isinstance(entry, dict):
                continue
            item_id = str(entry.get("id") or entry.get("uuid") or "")
            name = str(entry.get("name") or entry.get("title") or entry.get("code") or item_id)
            if not item_id:
                continue
            parsed.append(
                CloudResourceItem(
                    id=item_id,
                    name=name,
                    code=entry.get("code"),
                    raw=entry,
                )
            )
        return parsed

    async def discover_resources(
        self,
        connection_id: str,
        organization_id: str | None = None,
        tenant_id: str | None = None,
        project_id: str | None = None,
        gateway_id: str | None = None,
        device_id: str | None = None,
    ) -> CloudDiscoveryResult:
        conn = await self.get_connection_model(connection_id)
        cloud_client = await self.build_managed_client(conn)

        if (
            conn.auth_mode != "api_key"
            and not cloud_client.access_token
            and not cloud_client.refresh_token
        ):
            reason = "Authentication required: no active session tokens stored"
            await self.handle_refresh_rejected(conn.id, reason)
            if self._session_factory is not None:
                await self._session.refresh(conn)
            raise CloudClientRefreshRejectedError(reason)

        org_id = organization_id or conn.organization_id
        ten_id = tenant_id or conn.tenant_id
        proj_id = project_id or conn.project_id

        discovered: dict[str, list[CloudResourceItem]] = {
            "organizations": [],
            "tenants": [],
            "projects": [],
            "gateways": [],
            "devices": [],
            "sensors": [],
        }
        warnings: list[str] = []

        try:
            async with cloud_client:
                discovered["organizations"] = self._parse_resource_list(
                    await cloud_client.list_organizations()
                )

                try:
                    discovered["tenants"] = self._parse_resource_list(
                        await cloud_client.list_tenants(org_id)
                    )
                except CloudClientResponseError as exc:
                    if exc.status_code == 404 and org_id is None and discovered["organizations"]:
                        tenant_items: list[CloudResourceItem] = []
                        for org in discovered["organizations"]:
                            try:
                                tenant_items.extend(
                                    self._parse_resource_list(
                                        await cloud_client.list_tenants(org.id)
                                    )
                                )
                            except CloudClientResponseError as inner_exc:
                                warnings.append(f"tenants({org.id}): {inner_exc}")
                        discovered["tenants"] = tenant_items
                    else:
                        warnings.append(f"tenants: {exc}")

                try:
                    discovered["projects"] = self._parse_resource_list(
                        await cloud_client.list_projects(ten_id)
                    )
                except CloudClientResponseError as exc:
                    if exc.status_code == 404 and ten_id is None and discovered["tenants"]:
                        project_items: list[CloudResourceItem] = []
                        for tenant in discovered["tenants"]:
                            try:
                                project_items.extend(
                                    self._parse_resource_list(
                                        await cloud_client.list_projects(tenant.id)
                                    )
                                )
                            except CloudClientResponseError as inner_exc:
                                warnings.append(f"projects({tenant.id}): {inner_exc}")
                        discovered["projects"] = project_items
                    else:
                        warnings.append(f"projects: {exc}")

                if proj_id:
                    try:
                        discovered["gateways"] = self._parse_resource_list(
                            await cloud_client.list_gateways(proj_id)
                        )
                    except CloudClientResponseError as exc:
                        warnings.append(f"gateways: {exc}")

                if gateway_id:
                    try:
                        discovered["devices"] = self._parse_resource_list(
                            await cloud_client.list_devices(gateway_id)
                        )
                    except CloudClientResponseError as exc:
                        warnings.append(f"devices: {exc}")

                if device_id:
                    try:
                        discovered["sensors"] = self._parse_resource_list(
                            await cloud_client.list_sensors(device_id)
                        )
                    except CloudClientResponseError as exc:
                        warnings.append(f"sensors: {exc}")
        except CloudClientRefreshRejectedError as exc:
            if self._session_factory is not None:
                await self._session.refresh(conn)
            else:
                conn.connection_state = ConnectionState.AUTH_REQUIRED
                conn.last_error = str(exc)
                await self._session.commit()
            raise
        except CloudClientAuthError as exc:
            cached = self._auth_coordinator.get_cached(conn.id)
            if cached is not None and cached.auth_required:
                if self._session_factory is not None:
                    await self._session.refresh(conn)
                raise CloudClientRefreshRejectedError(str(exc)) from exc
            conn.connection_state = ConnectionState.AUTH_FAILED
            conn.last_error = str(exc)
            await self._session.commit()
            raise
        except CloudClientConnectionError as exc:
            conn.connection_state = ConnectionState.UNREACHABLE
            conn.last_error = str(exc)
            await self._session.commit()
            raise
        except CloudClientResponseError as exc:
            conn.connection_state = ConnectionState.ERROR
            conn.last_error = str(exc)
            await self._session.commit()
            raise

        if self._session_factory is not None:
            await self._session.refresh(conn)
        conn.connection_state = ConnectionState.CONNECTED
        conn.last_connected_at = datetime.now(timezone.utc)
        conn.last_error = None
        await self._session.commit()

        has_any = any(discovered.values())
        disc_status = "partial" if warnings else ("success" if has_any else "empty")
        return CloudDiscoveryResult(
            connection_id=conn.id,
            status=disc_status,
            auth_required=False,
            organizations=discovered["organizations"],
            tenants=discovered["tenants"],
            projects=discovered["projects"],
            gateways=discovered["gateways"],
            devices=discovered["devices"],
            sensors=discovered["sensors"],
            warnings=warnings,
        )
