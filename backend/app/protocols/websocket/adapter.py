"""WSS northbound protocol adapter synchronized with PC1 Phase 4C contracts."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import logging
import ssl
from typing import Any, Callable
import uuid

import aiohttp
import httpx

from app.core.security import SecurityManager
from app.database.models.base import DeliveryState, ProtocolDirection, ProtocolType
from app.protocols.base import (
    AdapterStatus,
    BaseProtocolAdapter,
    CommandAckResult,
    CommandCallback,
    ProtocolCapability,
    PublishResult,
    UnifiedTelemetryEvent,
)
from app.protocols.http.adapter import HttpAdapterClientFactory, _default_http_client_factory
from app.protocols.mqtt.adapter import parse_mqtt_command_payload


logger = logging.getLogger(__name__)

WebSocketConnector = Callable[..., Any]


class WebSocketAdapterError(Exception):
    """Base error raised by WebSocketProtocolAdapter."""


class WebSocketAuthError(WebSocketAdapterError):
    """Raised when WSS ticket bootstrap, handshake, or session auth fails."""


class WebSocketProtocolAdapter(BaseProtocolAdapter):
    """Device-scoped authenticated WebSocket (WSS) adapter for `/api/v1/telemetry/ws/devices/{device_id}`."""

    protocol = ProtocolType.WEBSOCKET
    direction = ProtocolDirection.NORTHBOUND

    def __init__(
        self,
        config: dict[str, Any] | None = None,
        *,
        ws_connector: WebSocketConnector | None = None,
        http_client_factory: HttpAdapterClientFactory | None = None,
    ) -> None:
        super().__init__(config)
        self._operational = True
        self._ws_connector = ws_connector or self.config.get("ws_connector")
        self._http_client_factory: HttpAdapterClientFactory = (
            http_client_factory
            or self.config.get("http_client_factory")
            or _default_http_client_factory
        )
        self._session: aiohttp.ClientSession | None = None
        self._ws: Any | None = None
        self._recv_task: asyncio.Task[None] | None = None
        self._pending_acks: dict[str, asyncio.Future[dict[str, Any]]] = {}
        self._pending_hb_acks: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._connected_frame_future: asyncio.Future[dict[str, Any]] | None = None
        self._hb_seq: int = 0
        self._server_session_id: str | None = None
        self._command_callback: CommandCallback | None = None

    def capabilities(self) -> frozenset[ProtocolCapability]:
        return frozenset(
            {
                ProtocolCapability.TELEMETRY_PUBLISH,
                ProtocolCapability.COMMAND_RECEIVE,
                ProtocolCapability.COMMAND_RESPONSE,
                ProtocolCapability.HEALTH_CHECK,
                ProtocolCapability.HEARTBEAT,
                ProtocolCapability.TLS_SUPPORT,
            }
        )

    def _base_url(self) -> str:
        return str(self.config.get("base_url") or "").strip().rstrip("/")

    def _api_prefix(self) -> str:
        raw = str(self.config.get("api_prefix") or "/api/v1").strip("/")
        return f"/{raw}" if raw else ""

    def _auth_mode(self) -> str:
        return str(self.config.get("ws_auth_mode") or "ticket").strip().lower()

    def _resolve_ws_url(self) -> str:
        device_id = str(self.config.get("device_id") or "")
        explicit = str(self.config.get("ws_url") or "").strip()
        if explicit:
            return explicit
        base_url = self._base_url()
        if not base_url:
            return ""
        ws_path = str(self.config.get("ws_path") or f"/api/v1/telemetry/ws/devices/{device_id}")
        if not ws_path.startswith("/"):
            ws_path = "/" + ws_path
        if base_url.startswith("https://"):
            return "wss://" + base_url[len("https://") :] + ws_path
        if base_url.startswith("http://"):
            return "ws://" + base_url[len("http://") :] + ws_path
        return base_url + ws_path

    def _resolve_verify(self) -> bool | str:
        verify_tls = bool(self.config.get("verify_tls", True))
        if not verify_tls:
            return False
        ca_cert_path = self.config.get("ca_cert_path")
        if ca_cert_path:
            return str(SecurityManager.validate_ca_cert_path(str(ca_cert_path)))
        return True

    def _build_ssl_context(self, ws_url: str) -> ssl.SSLContext | bool | None:
        if not ws_url.startswith("wss://"):
            return None
        verify_tls = bool(self.config.get("verify_tls", True))
        if not verify_tls:
            return False
        ca_cert_path = self.config.get("ca_cert_path")
        if ca_cert_path:
            resolved = SecurityManager.validate_ca_cert_path(str(ca_cert_path))
            return ssl.create_default_context(cafile=str(resolved))
        return ssl.create_default_context()

    async def _bootstrap_ticket(self, device_id: str, api_key: str, timeout: float) -> str:
        base_url = self._base_url()
        if not base_url:
            raise WebSocketAdapterError("HTTPS base_url is required for ws-ticket bootstrap")
        url = f"{base_url}{self._api_prefix()}/devices/{device_id}/ws-ticket"
        verify = self._resolve_verify()
        async with self._http_client_factory(verify, timeout) as client:
            try:
                resp = await client.post(url, headers={"X-Device-Key": api_key})
            except (httpx.ConnectError, httpx.TimeoutException) as exc:
                raise WebSocketAdapterError(f"ws-ticket bootstrap unreachable: {exc}") from exc
            except httpx.HTTPError as exc:
                raise WebSocketAdapterError(f"ws-ticket bootstrap failed: {exc}") from exc

        if resp.status_code in (401, 403):
            raise WebSocketAuthError(f"ws-ticket authentication rejected (HTTP {resp.status_code})")
        if resp.status_code >= 400:
            raise WebSocketAdapterError(f"ws-ticket endpoint returned HTTP {resp.status_code}: {resp.text[:200]}")

        body = resp.json() if resp.content else {}
        ticket = body.get("ticket")
        if not ticket:
            raise WebSocketAdapterError("ws-ticket response missing 'ticket'")
        return str(ticket)

    async def connect(self) -> None:
        ws_url = self._resolve_ws_url()
        if not ws_url:
            raise WebSocketAdapterError("WebSocket URL (ws_url or base_url) is required")

        api_key = self.config.get("api_key") or self.config.get("device_api_key")
        if not api_key:
            self._auth_failed = True
            self._status = AdapterStatus.ERROR
            self._last_error = "Device WebSocket API key (X-Device-Key) is not provisioned"
            raise WebSocketAuthError(self._last_error)

        if ws_url.startswith("ws://") and bool(self.config.get("verify_tls", True)):
            if not bool(self.config.get("allow_insecure_ws", False)):
                self._auth_failed = True
                self._status = AdapterStatus.ERROR
                self._last_error = "Refusing to send device credentials over unencrypted ws:// transport"
                raise WebSocketAuthError(self._last_error)

        ssl_opt = self._build_ssl_context(ws_url)
        timeout = min(60.0, max(1.0, float(self.config.get("timeout_seconds", 10.0))))
        device_id = str(self.config.get("device_id") or "")
        auth_mode = self._auth_mode()

        self._status = AdapterStatus.CONNECTING
        self._auth_failed = False

        headers: dict[str, str] = {}
        target_url = ws_url
        if auth_mode == "ticket":
            if self._base_url():
                try:
                    ticket = await self._bootstrap_ticket(device_id, str(api_key), timeout)
                except WebSocketAuthError as exc:
                    self._auth_failed = True
                    self._status = AdapterStatus.ERROR
                    self._last_error = str(exc)
                    raise
                except Exception as exc:
                    self._status = AdapterStatus.ERROR
                    self._last_error = str(exc)
                    raise
                sep = "&" if "?" in target_url else "?"
                target_url = f"{target_url}{sep}ticket={ticket}"
            else:
                headers["X-Device-Key"] = str(api_key)
        else:
            headers["X-Device-Key"] = str(api_key)

        loop = asyncio.get_running_loop()
        self._connected_frame_future = loop.create_future()

        try:
            if self._ws_connector is not None:
                self._ws = await self._ws_connector(target_url, headers=headers, ssl=ssl_opt, timeout=timeout)
            else:
                self._session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=timeout))
                self._ws = await self._session.ws_connect(
                    target_url,
                    headers=headers,
                    ssl=ssl_opt,
                    heartbeat=float(self.config.get("ws_ping_interval_sec", 25.0)),
                )
            self._recv_task = asyncio.create_task(self._receive_loop(), name="ves-ws-recv")

            # Wait briefly for PC1 {"type": "connected", ...} confirmation (if server sends it)
            welcome_timeout = float(self.config.get("connect_welcome_timeout_sec", 2.0))
            if self._connected_frame_future is not None:
                try:
                    welcome = await asyncio.wait_for(self._connected_frame_future, timeout=welcome_timeout)
                    self._server_session_id = welcome.get("session_id")
                except asyncio.TimeoutError:
                    # Only fail if socket already closed with auth error; otherwise allow connections
                    if getattr(self._ws, "closed", False):
                        raise WebSocketAuthError("WebSocket closed before session confirmation")

            self._status = AdapterStatus.CONNECTED
            self._connected_at = datetime.now(timezone.utc)
            self._last_error = None
        except aiohttp.WSServerHandshakeError as exc:
            if exc.status in (401, 403):
                self._auth_failed = True
                self._status = AdapterStatus.ERROR
                self._last_error = f"WebSocket authentication rejected (HTTP {exc.status})"
                await self.disconnect(preserve_error=True)
                raise WebSocketAuthError(self._last_error) from exc
            self._status = AdapterStatus.ERROR
            self._last_error = f"WebSocket handshake failed (HTTP {exc.status}): {exc.message}"
            await self.disconnect(preserve_error=True)
            raise WebSocketAdapterError(self._last_error) from exc
        except WebSocketAuthError:
            self._auth_failed = True
            self._status = AdapterStatus.ERROR
            await self.disconnect(preserve_error=True)
            raise
        except Exception as exc:
            self._status = AdapterStatus.ERROR
            self._last_error = f"WebSocket connection error: {exc}"
            await self.disconnect(preserve_error=True)
            if isinstance(exc, WebSocketAdapterError):
                raise
            raise WebSocketAdapterError(self._last_error) from exc
        finally:
            self._connected_frame_future = None

    async def disconnect(self, *, preserve_error: bool = False) -> None:
        if not preserve_error:
            self._status = AdapterStatus.STOPPED
        if self._recv_task is not None and not self._recv_task.done():
            self._recv_task.cancel()
            try:
                await self._recv_task
            except asyncio.CancelledError:
                pass
            except Exception:
                pass
        self._recv_task = None

        for fut in list(self._pending_acks.values()):
            if not fut.done():
                fut.cancel()
        self._pending_acks.clear()

        for fut in list(self._pending_hb_acks.values()):
            if not fut.done():
                fut.cancel()
        self._pending_hb_acks.clear()

        if self._connected_frame_future is not None and not self._connected_frame_future.done():
            self._connected_frame_future.cancel()

        if self._ws is not None:
            try:
                await self._ws.close()
            except Exception:
                pass
            self._ws = None
        if self._session is not None:
            try:
                await self._session.close()
            except Exception:
                pass
            self._session = None

    def is_connected(self) -> bool:
        return (
            self._ws is not None
            and not getattr(self._ws, "closed", False)
            and self._status == AdapterStatus.CONNECTED
        )

    async def _receive_loop(self) -> None:
        assert self._ws is not None
        try:
            async for msg in self._ws:
                if msg.type == aiohttp.WSMsgType.TEXT:
                    self._rx_count += 1
                    await self._handle_text_frame(msg.data)
                elif msg.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED, aiohttp.WSMsgType.ERROR):
                    close_code = getattr(self._ws, "close_code", None)
                    if close_code in (4401, 4403):
                        self._auth_failed = True
                        self._last_error = f"WebSocket closed with auth/session code {close_code}"
                        if self._connected_frame_future is not None and not self._connected_frame_future.done():
                            self._connected_frame_future.set_exception(WebSocketAuthError(self._last_error))
                    break
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._last_error = f"WebSocket receive error: {exc}"
        finally:
            if self._status != AdapterStatus.STOPPED:
                self._status = AdapterStatus.ERROR if self._auth_failed else AdapterStatus.DISCONNECTED
                self._notify_disconnect(self._last_error or "WebSocket closed")

    async def _handle_text_frame(self, raw_text: str) -> None:
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError:
            return
        if not isinstance(data, dict):
            return

        msg_type = str(data.get("type") or "").lower()
        if msg_type == "connected":
            if self._connected_frame_future is not None and not self._connected_frame_future.done():
                self._connected_frame_future.set_result(data)
            return

        if msg_type in ("telemetry_ack", "ack", "error"):
            event_id = data.get("event_id")
            if event_id and str(event_id) in self._pending_acks:
                fut = self._pending_acks.get(str(event_id))
                if fut is not None and not fut.done():
                    fut.set_result(data)
            return

        if msg_type == "heartbeat_ack":
            seq = data.get("seq")
            if seq is not None and int(seq) in self._pending_hb_acks:
                fut = self._pending_hb_acks.get(int(seq))
                if fut is not None and not fut.done():
                    fut.set_result(data)
            return

        if msg_type == "command" and self._command_callback is not None:
            dev_id = str(data.get("device_id") or self.config.get("device_id") or "")
            envelope = parse_mqtt_command_payload(
                f"localiot/v1/devices/{dev_id}/commands",
                raw_text,
            )
            await self._command_callback(envelope)

    async def send_telemetry(self, event: UnifiedTelemetryEvent) -> PublishResult:
        payload = event.to_cloud_payload()
        payload["event_id"] = event.event_id
        return await self.publish_raw_telemetry(event.device_id, payload)

    async def publish_raw_telemetry(
        self,
        device_id: str,
        payload: dict[str, Any],
    ) -> PublishResult:
        if not self.is_connected() or self._ws is None:
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.BUFFERED,
                protocol_ack=False,
                error="WebSocket adapter is disconnected",
            )

        event_id = str(payload.get("event_id") or uuid.uuid4())
        frame = {
            "type": "telemetry",
            "sensor": payload["sensor"],
            "value": payload["value"],
            "timestamp": payload["timestamp"],
            "event_id": event_id,
        }
        loop = asyncio.get_running_loop()
        ack_future: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending_acks[event_id] = ack_future
        ack_timeout = float(self.config.get("ack_timeout_sec", 5.0))

        try:
            await self._ws.send_str(json.dumps(frame, separators=(",", ":")))
            self._tx_count += 1
            ack_data = await asyncio.wait_for(ack_future, timeout=ack_timeout)

            ack_type = str(ack_data.get("type") or "").lower()
            ack_status = str(ack_data.get("status") or "").lower()
            enqueued = bool(ack_data.get("enqueued", True))
            downstream_persisted = bool(ack_data.get("downstream_persisted", False))
            duplicate = bool(ack_data.get("duplicate", False))
            stream_id = ack_data.get("stream_id")

            if ack_type == "error" or ack_status in ("rejected", "error", "failed"):
                err_code = int(ack_data.get("code") or 0)
                is_auth = err_code in (401, 403, 4401, 4403)
                err_msg = str(ack_data.get("error") or ack_data.get("message") or "WebSocket telemetry rejected")
                if is_auth:
                    self._auth_failed = True
                    self._status = AdapterStatus.ERROR
                self._last_error = err_msg
                return PublishResult(
                    accepted=False,
                    delivery_state=DeliveryState.BUFFERED if is_auth else DeliveryState.FAILED,
                    protocol_ack=True,
                    auth_error=is_auth,
                    permanent_error=not is_auth and bool(ack_data.get("permanent", err_code in (400, 404, 422))),
                    event_id=event_id,
                    error=err_msg,
                )

            if ack_status in ("accepted", "ok", "stored", "verified") and (enqueued or duplicate):
                self._last_error = None
                return PublishResult(
                    accepted=True,
                    delivery_state=(
                        DeliveryState.VERIFIED if downstream_persisted else DeliveryState.ACCEPTED
                    ),
                    protocol_ack=True,
                    event_id=str(ack_data.get("event_id") or event_id),
                    stream_id=str(stream_id) if stream_id is not None else None,
                    enqueued=enqueued,
                    downstream_persisted=downstream_persisted,
                    duplicate=duplicate,
                )

            self._last_error = f"WebSocket telemetry not enqueued (status={ack_data.get('status')}, enqueued={enqueued})"
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.BUFFERED,
                protocol_ack=True,
                event_id=event_id,
                enqueued=enqueued,
                downstream_persisted=downstream_persisted,
                duplicate=duplicate,
                error=self._last_error,
            )
        except asyncio.TimeoutError:
            self._retransmission_count += 1
            self._last_error = f"WebSocket telemetry_ack timeout for event {event_id}"
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.BUFFERED,
                protocol_ack=False,
                event_id=event_id,
                error=self._last_error,
            )
        except Exception as exc:
            self._status = AdapterStatus.DISCONNECTED
            self._last_error = f"WebSocket send failed: {exc}"
            self._notify_disconnect(self._last_error)
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.BUFFERED,
                protocol_ack=False,
                event_id=event_id,
                error=self._last_error,
            )
        finally:
            self._pending_acks.pop(event_id, None)

    async def send_heartbeat(self, device_id: str, payload: dict[str, Any]) -> bool:
        """Send PC1 WebSocket heartbeat frame and await `heartbeat_ack`."""
        if not self.is_connected() or self._ws is None:
            return False
        self._hb_seq += 1
        seq = self._hb_seq
        frame = {
            "type": "heartbeat",
            "seq": seq,
            "stats": {
                "offline_queue_depth": int(payload.get("offline_queue_depth", payload.get("queue_depth", 0))),
                "retransmissions": int(payload.get("retransmissions", self._retransmission_count)),
                "error_count": int(payload.get("error_count", 0)),
                "adapter_state": str(payload.get("adapter_state") or self._status.value),
            },
        }
        loop = asyncio.get_running_loop()
        ack_fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending_hb_acks[seq] = ack_fut
        ack_timeout = float(self.config.get("ack_timeout_sec", 5.0))
        try:
            await self._ws.send_str(json.dumps(frame, separators=(",", ":")))
            ack = await asyncio.wait_for(ack_fut, timeout=ack_timeout)
            return str(ack.get("status") or "").lower() in ("ok", "accepted")
        except asyncio.TimeoutError:
            self._last_error = f"WebSocket heartbeat_ack timeout for seq {seq}"
            return False
        except Exception as exc:
            self._last_error = str(exc)
            self._status = AdapterStatus.DISCONNECTED
            self._notify_disconnect(self._last_error)
            return False
        finally:
            self._pending_hb_acks.pop(seq, None)

    async def subscribe_commands(
        self,
        device_ids: list[str],
        callback: CommandCallback,
    ) -> None:
        self._command_callback = callback

    async def send_command_response(self, result: CommandAckResult) -> None:
        if not self.is_connected() or self._ws is None:
            raise WebSocketAdapterError("WebSocket adapter is disconnected")
        iso_ts = result.timestamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        frame = {
            "type": "command_response",
            "command_id": result.command_id,
            "device_id": result.device_id,
            "status": result.status.value,
            "message": result.message,
            "details": result.details,
            "timestamp": iso_ts,
        }
        await self._ws.send_str(json.dumps(frame, separators=(",", ":")))
