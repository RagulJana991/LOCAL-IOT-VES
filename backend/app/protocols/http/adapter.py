"""HTTPS northbound protocol adapter synchronized with PC1 Phase 4A contracts."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import logging
from typing import Any, Callable
import uuid

import httpx

from app.core.security import SecurityManager
from app.database.models.base import DeliveryState, ProtocolDirection, ProtocolType
from app.protocols.base import (
    AdapterStatus,
    BaseProtocolAdapter,
    ProtocolCapability,
    PublishResult,
    UnifiedTelemetryEvent,
)


logger = logging.getLogger(__name__)

HttpAdapterClientFactory = Callable[[bool | str, float], httpx.AsyncClient]


class HttpAdapterError(Exception):
    """Base error raised by HttpProtocolAdapter."""


class HttpAuthError(HttpAdapterError):
    """Raised when device API key authentication fails or credentials are missing."""


def _default_http_client_factory(verify: bool | str, timeout: float) -> httpx.AsyncClient:
    return httpx.AsyncClient(verify=verify, timeout=timeout)


class HttpProtocolAdapter(BaseProtocolAdapter):
    """HTTPS northbound adapter for PC1 `/devices/{id}/telemetry` & `/devices/{id}/heartbeat`."""

    protocol = ProtocolType.HTTP
    direction = ProtocolDirection.NORTHBOUND

    def __init__(
        self,
        config: dict[str, Any] | None = None,
        *,
        http_client_factory: HttpAdapterClientFactory | None = None,
    ) -> None:
        super().__init__(config)
        self._operational = True
        self._client_factory: HttpAdapterClientFactory = (
            http_client_factory
            or self.config.get("http_client_factory")
            or _default_http_client_factory
        )
        self._client: httpx.AsyncClient | None = None

    def capabilities(self) -> frozenset[ProtocolCapability]:
        return frozenset(
            {
                ProtocolCapability.TELEMETRY_PUBLISH,
                ProtocolCapability.HEALTH_CHECK,
                ProtocolCapability.HEARTBEAT,
                ProtocolCapability.TLS_SUPPORT,
                ProtocolCapability.DOWNSTREAM_VERIFY,
            }
        )

    def _resolve_verify(self) -> bool | str:
        verify_tls = bool(self.config.get("verify_tls", True))
        if not verify_tls:
            return False
        ca_cert_path = self.config.get("ca_cert_path")
        if ca_cert_path:
            resolved = SecurityManager.validate_ca_cert_path(str(ca_cert_path))
            return str(resolved)
        return True

    def _base_url(self) -> str:
        return str(self.config.get("base_url") or "").strip().rstrip("/")

    def _api_prefix(self) -> str:
        raw = str(self.config.get("api_prefix") or "/api/v1").strip("/")
        return f"/{raw}" if raw else ""

    def _build_url(self, path: str) -> str:
        return f"{self._base_url()}{self._api_prefix()}/{path.lstrip('/')}"

    def _device_headers(self) -> dict[str, str]:
        api_key = self.config.get("api_key") or self.config.get("device_api_key")
        if not api_key:
            return {}
        return {"X-Device-Key": str(api_key)}

    async def connect(self) -> None:
        base_url = self._base_url()
        if not base_url:
            raise HttpAdapterError("HTTP base_url is required")

        api_key = self.config.get("api_key") or self.config.get("device_api_key")
        if not api_key:
            self._auth_failed = True
            self._status = AdapterStatus.ERROR
            self._last_error = "Device HTTP API key (X-Device-Key) is not provisioned"
            raise HttpAuthError(self._last_error)

        if base_url.startswith("http://") and bool(self.config.get("verify_tls", True)):
            if not bool(self.config.get("allow_insecure_http", False)):
                self._status = AdapterStatus.ERROR
                self._last_error = "Refusing to send X-Device-Key over unencrypted HTTP when verify_tls is enabled"
                raise HttpAuthError(self._last_error)

        verify = self._resolve_verify()
        timeout = min(60.0, max(1.0, float(self.config.get("timeout_seconds", 10.0))))

        self._status = AdapterStatus.CONNECTING
        self._auth_failed = False
        self._client = self._client_factory(verify, timeout)

        try:
            resp = await self._client.get(f"{base_url}/healthz")
            if resp.status_code == 404:
                resp = await self._client.get(f"{base_url}/health")
            if resp.status_code >= 500:
                raise HttpAdapterError(f"Cloud server health returned HTTP {resp.status_code}")
            self._status = AdapterStatus.CONNECTED
            self._connected_at = datetime.now(timezone.utc)
            self._last_error = None
        except Exception as exc:
            self._status = AdapterStatus.ERROR
            self._last_error = str(exc)
            await self.disconnect(preserve_error=True)
            if isinstance(exc, HttpAdapterError):
                raise
            raise HttpAdapterError(f"HTTPS connection probe failed for {base_url}: {exc}") from exc

    async def disconnect(self, *, preserve_error: bool = False) -> None:
        if not preserve_error:
            self._status = AdapterStatus.STOPPED
        client = self._client
        self._client = None
        if client is not None:
            try:
                await client.aclose()
            except Exception:
                pass

    def is_connected(self) -> bool:
        return self._client is not None and self._status == AdapterStatus.CONNECTED

    async def send_telemetry(self, event: UnifiedTelemetryEvent) -> PublishResult:
        payload = event.to_cloud_payload()
        payload["event_id"] = event.event_id
        return await self.publish_raw_telemetry(event.device_id, payload)

    async def publish_raw_telemetry(
        self,
        device_id: str,
        payload: dict[str, Any],
    ) -> PublishResult:
        if not self.is_connected() or self._client is None:
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.BUFFERED,
                protocol_ack=False,
                error="HTTP adapter is disconnected",
            )

        event_id = str(payload.get("event_id") or uuid.uuid4())
        body: dict[str, Any] = {
            "sensor": payload["sensor"],
            "value": payload["value"],
            "timestamp": payload["timestamp"],
            "event_id": event_id,
        }

        url = self._build_url(f"devices/{device_id}/telemetry")
        headers = self._device_headers()
        max_inline_retries = max(0, min(3, int(self.config.get("inline_retries", 1))))

        last_err = "Unknown HTTP error"
        for attempt in range(max_inline_retries + 1):
            if attempt > 0:
                self._retransmission_count += 1
                await asyncio.sleep(min(2.0, 0.25 * (2 ** (attempt - 1))))
            try:
                resp = await self._client.post(url, json=body, headers=headers)
            except (httpx.ConnectError, httpx.TimeoutException) as exc:
                last_err = f"HTTP transport error: {exc}"
                self._last_error = last_err
                if attempt < max_inline_retries:
                    continue
                self._status = AdapterStatus.DISCONNECTED
                self._notify_disconnect(last_err)
                return PublishResult(
                    accepted=False,
                    delivery_state=DeliveryState.BUFFERED,
                    protocol_ack=False,
                    event_id=event_id,
                    error=last_err,
                )
            except httpx.HTTPError as exc:
                last_err = f"HTTP client error: {exc}"
                self._last_error = last_err
                return PublishResult(
                    accepted=False,
                    delivery_state=DeliveryState.BUFFERED,
                    protocol_ack=False,
                    event_id=event_id,
                    error=last_err,
                )

            if resp.status_code in (200, 201, 202):
                resp_data = resp.json() if resp.content else {}
                status_str = str(resp_data.get("status") or "").lower()
                enqueued = bool(resp_data.get("enqueued", True))
                downstream_persisted = bool(resp_data.get("downstream_persisted", False))
                duplicate = bool(resp_data.get("duplicate", False))
                stream_id = resp_data.get("stream_id")
                if status_str and status_str not in ("accepted", "ok", "queued", "stored"):
                    last_err = f"PC1 returned non-accepted status '{resp_data.get('status')}'"
                    self._last_error = last_err
                    return PublishResult(
                        accepted=False,
                        delivery_state=DeliveryState.BUFFERED,
                        protocol_ack=True,
                        http_status=resp.status_code,
                        event_id=event_id,
                        stream_id=stream_id,
                        enqueued=enqueued,
                        downstream_persisted=downstream_persisted,
                        duplicate=duplicate,
                        error=last_err,
                    )
                if not enqueued and not duplicate:
                    last_err = "PC1 returned HTTP 202 with enqueued=false before Redis stream enqueue"
                    self._last_error = last_err
                    return PublishResult(
                        accepted=False,
                        delivery_state=DeliveryState.BUFFERED,
                        protocol_ack=True,
                        http_status=resp.status_code,
                        event_id=event_id,
                        stream_id=stream_id,
                        enqueued=False,
                        downstream_persisted=downstream_persisted,
                        duplicate=duplicate,
                        error=last_err,
                    )

                self._tx_count += 1
                self._last_error = None
                return PublishResult(
                    accepted=True,
                    delivery_state=(
                        DeliveryState.VERIFIED if downstream_persisted else DeliveryState.ACCEPTED
                    ),
                    protocol_ack=True,
                    http_status=resp.status_code,
                    event_id=str(resp_data.get("event_id") or event_id),
                    stream_id=str(stream_id) if stream_id is not None else None,
                    enqueued=enqueued,
                    downstream_persisted=downstream_persisted,
                    duplicate=duplicate,
                )

            if resp.status_code in (401, 403):
                # Recoverable authentication failure: retain queued readings in outbox until fixed
                self._auth_failed = True
                self._status = AdapterStatus.ERROR
                self._last_error = f"Device HTTP auth failed (HTTP {resp.status_code})"
                return PublishResult(
                    accepted=False,
                    delivery_state=DeliveryState.BUFFERED,
                    protocol_ack=False,
                    http_status=resp.status_code,
                    auth_error=True,
                    permanent_error=False,
                    event_id=event_id,
                    error=self._last_error,
                )

            if resp.status_code in (400, 404, 422):
                self._last_error = f"Telemetry rejected by PC1 (HTTP {resp.status_code}): {resp.text[:200]}"
                return PublishResult(
                    accepted=False,
                    delivery_state=DeliveryState.FAILED,
                    protocol_ack=False,
                    http_status=resp.status_code,
                    permanent_error=True,
                    event_id=event_id,
                    error=self._last_error,
                )

            last_err = f"PC1 returned transient HTTP {resp.status_code}"
            self._last_error = last_err
            if resp.status_code in (429, 500, 502, 503, 504) and attempt < max_inline_retries:
                continue
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.BUFFERED,
                protocol_ack=False,
                http_status=resp.status_code,
                event_id=event_id,
                error=last_err,
            )

        return PublishResult(
            accepted=False,
            delivery_state=DeliveryState.BUFFERED,
            protocol_ack=False,
            event_id=event_id,
            error=last_err,
        )

    async def send_heartbeat(self, device_id: str, payload: dict[str, Any]) -> bool:
        """POST device heartbeat & edge metrics to `/api/v1/devices/{device_id}/heartbeat`."""
        if not self.is_connected() or self._client is None:
            return False
        url = self._build_url(f"devices/{device_id}/heartbeat")
        hb_body = {
            "protocol": str(payload.get("protocol") or "HTTP"),
            "adapter_state": str(payload.get("adapter_state") or self._status.value),
            "offline_queue_depth": int(payload.get("offline_queue_depth", payload.get("queue_depth", 0))),
            "retransmissions": int(payload.get("retransmissions", self._retransmission_count)),
            "error_count": int(payload.get("error_count", 0)),
            "messages_sent": int(payload.get("messages_sent", self._tx_count)),
            "last_error": payload.get("last_error"),
            "timestamp": payload.get("timestamp") or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        try:
            resp = await self._client.post(url, json=hb_body, headers=self._device_headers())
            if resp.status_code in (401, 403):
                self._auth_failed = True
                self._status = AdapterStatus.ERROR
                self._last_error = f"Heartbeat auth failed (HTTP {resp.status_code})"
                return False
            return resp.status_code < 400
        except Exception as exc:
            self._last_error = str(exc)
            self._status = AdapterStatus.DISCONNECTED
            self._notify_disconnect(self._last_error)
            return False

    async def verify_downstream_telemetry(
        self,
        device_id: str,
        sensor_code: str,
        timestamp_iso: str,
    ) -> bool:
        """Check whether an accepted reading is queryable in PC1 downstream telemetry storage."""
        if not self.is_connected() or self._client is None:
            return False
        token = self.config.get("operator_token")
        headers = {"Authorization": f"Bearer {token}"} if token else self._device_headers()
        url = self._build_url(f"devices/{device_id}/telemetry/latest")
        try:
            resp = await self._client.get(url, headers=headers)
            if resp.status_code != 200:
                return False
            data = resp.json()
            entries = data if isinstance(data, list) else [data]
            return any(
                isinstance(item, dict)
                and str(item.get("sensor_code", "")).upper() == sensor_code.upper()
                and str(item.get("timestamp", "")) >= timestamp_iso[:19]
                for item in entries
            )
        except Exception:
            return False
