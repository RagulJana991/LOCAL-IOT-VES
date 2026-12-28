"""Paho MQTT 2.1 northbound runtime adapter with verified TLS and QoS 1 acks."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import logging
import ssl
from typing import Any, Callable

import paho.mqtt.client as mqtt
from paho.mqtt.enums import CallbackAPIVersion

from app.core.security import SecurityManager
from app.database.models.base import DeliveryState, ProtocolDirection, ProtocolType
from app.protocols.base import (
    AdapterStatus,
    BaseProtocolAdapter,
    CloudCommandEnvelope,
    CommandAckResult,
    CommandCallback,
    ProtocolCapability,
    PublishResult,
    UnifiedTelemetryEvent,
)


logger = logging.getLogger(__name__)

MqttClientFactory = Callable[[str], Any]


class MqttAdapterError(Exception):
    """Base error raised by MqttProtocolAdapter."""


class MqttAuthError(MqttAdapterError):
    """Raised when the MQTT broker rejects device credentials."""


def default_mqtt_client_factory(client_id: str) -> mqtt.Client:
    """Create a Paho MQTT v2.1 client configured for MQTTv3.1.1."""
    return mqtt.Client(
        CallbackAPIVersion.VERSION2,
        client_id=client_id,
        protocol=mqtt.MQTTv311,
        clean_session=True,
    )


def _is_auth_failure_reason(reason_code: Any) -> bool:
    if isinstance(reason_code, int):
        return reason_code in (4, 5, 134, 135)
    name = str(getattr(reason_code, "getName", lambda: reason_code)()).lower()
    value = getattr(reason_code, "value", None)
    if isinstance(value, int) and value in (4, 5, 134, 135):
        return True
    return any(
        token in name
        for token in ("bad user name", "not authorized", "bad username", "unauthorized")
    )


def _is_reason_success(reason_code: Any) -> bool:
    if isinstance(reason_code, int):
        return reason_code == 0
    is_failure = getattr(reason_code, "is_failure", None)
    if is_failure is not None:
        return not bool(is_failure)
    return str(reason_code).lower() in ("0", "success", "granted qos 0", "granted qos 1", "granted qos 2")


def _parse_iso_datetime(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def parse_mqtt_command_payload(topic: str, raw_payload: bytes | str) -> CloudCommandEnvelope:
    """Parse inbound PC1 MQTT command payload into a normalized CloudCommandEnvelope."""
    text = raw_payload.decode("utf-8", errors="replace") if isinstance(raw_payload, bytes) else raw_payload
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("Command payload must be a JSON object")

    topic_parts = topic.strip("/").split("/")
    topic_device_id = topic_parts[3] if len(topic_parts) >= 5 and topic_parts[2] == "devices" else ""

    command_id = str(data.get("command_id") or data.get("id") or "").strip()
    command_name = str(
        data.get("command_name") or data.get("command_type") or data.get("command") or ""
    ).strip()
    device_id = str(data.get("device_id") or topic_device_id or "").strip()

    raw_params = data.get("parameters")
    if raw_params is None:
        raw_params = data.get("payload")
    if raw_params is None:
        raw_params = data.get("params")
    if raw_params is None:
        parameters: dict[str, Any] = {}
    elif isinstance(raw_params, dict):
        parameters = raw_params
    else:
        parameters = {"value": raw_params}

    if not command_id or not command_name or not device_id:
        raise ValueError("Command payload missing required command_id, command_name, or device_id")

    return CloudCommandEnvelope(
        command_id=command_id,
        device_id=device_id,
        command_name=command_name.upper(),
        parameters=parameters,
        issued_at=_parse_iso_datetime(
            data.get("issued_at") or data.get("sent_time") or data.get("timestamp")
        ),
        expires_at=_parse_iso_datetime(data.get("expires_at")),
    )


class MqttProtocolAdapter(BaseProtocolAdapter):
    """Paho MQTT 2.1 northbound adapter supporting TLS, QoS 1 acks, heartbeats, and commands."""

    protocol = ProtocolType.MQTT
    direction = ProtocolDirection.NORTHBOUND

    def __init__(
        self,
        config: dict[str, Any] | None = None,
        *,
        client_factory: MqttClientFactory | None = None,
    ) -> None:
        super().__init__(config)
        self._operational = True
        self._client_factory = client_factory or self.config.get("client_factory") or default_mqtt_client_factory
        self._client: Any | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._connect_event: asyncio.Event | None = None
        self._connect_error: Exception | None = None
        self._subscribed_devices: list[str] = []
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
                ProtocolCapability.SUBSCRIPTION,
            }
        )

    def _build_ssl_context(self) -> ssl.SSLContext | None:
        verify_tls = bool(self.config.get("verify_tls", True))
        use_tls = bool(self.config.get("use_tls", True))
        if not use_tls:
            return None
        ca_cert_path = self.config.get("ca_cert_path")
        if verify_tls:
            if ca_cert_path:
                resolved = SecurityManager.validate_ca_cert_path(str(ca_cert_path))
                return ssl.create_default_context(cafile=str(resolved))
            return ssl.create_default_context()
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def _handle_connect(self, client, _userdata, _flags, reason_code, _properties=None) -> None:
        if _is_reason_success(reason_code):
            self._auth_failed = False
            self._status = AdapterStatus.CONNECTED
            self._connected_at = datetime.now(timezone.utc)
            self._last_error = None
            self._connect_error = None
            for dev_id in self._subscribed_devices:
                self._subscribe_device_topics(client, dev_id)
        elif _is_auth_failure_reason(reason_code):
            self._auth_failed = True
            self._status = AdapterStatus.ERROR
            self._last_error = f"MQTT authentication failed: {reason_code}"
            self._connect_error = MqttAuthError(self._last_error)
        else:
            self._status = AdapterStatus.ERROR
            self._last_error = f"MQTT connection rejected: {reason_code}"
            self._connect_error = MqttAdapterError(self._last_error)

        if self._loop and self._connect_event:
            self._loop.call_soon_threadsafe(self._connect_event.set)

    def _handle_disconnect(self, _client, _userdata, _disconnect_flags, reason_code, _properties=None) -> None:
        reason_str = str(reason_code) if reason_code is not None else None
        if self._status != AdapterStatus.STOPPED:
            self._status = AdapterStatus.ERROR if self._auth_failed else AdapterStatus.DISCONNECTED
            if reason_str and not _is_reason_success(reason_code):
                self._last_error = f"Disconnected from MQTT broker: {reason_str}"
        for cb in self._disconnect_callbacks:
            try:
                if self._loop:
                    self._loop.call_soon_threadsafe(cb, reason_str)
                else:
                    cb(reason_str)
            except Exception:
                logger.exception("MQTT disconnect callback failed")

    def _handle_message(self, _client, _userdata, msg) -> None:
        self._rx_count += 1
        if self._command_callback is None or self._loop is None:
            return
        try:
            envelope = parse_mqtt_command_payload(msg.topic, msg.payload)
        except Exception as exc:
            logger.warning("Ignoring malformed MQTT command on %s: %s", msg.topic, exc)
            return

        async def _dispatch() -> None:
            assert self._command_callback is not None
            await self._command_callback(envelope)

        asyncio.run_coroutine_threadsafe(_dispatch(), self._loop)

    @staticmethod
    def _subscribe_device_topics(client: Any, device_id: str) -> None:
        client.subscribe(f"localiot/v1/devices/{device_id}/commands", qos=1)
        client.subscribe(f"localiot/v1/devices/{device_id}/commands/+", qos=1)

    async def connect(self) -> None:
        host = str(self.config.get("broker_host") or "").strip()
        port = int(self.config.get("broker_port", 8883))
        username = self.config.get("username")
        password = self.config.get("password")
        client_id = str(self.config.get("client_id") or f"ves-{username or 'client'}")
        keepalive = int(self.config.get("keepalive", 60))
        timeout = float(self.config.get("connect_timeout_sec", 10.0))

        if not host:
            raise MqttAdapterError("MQTT broker_host is required")

        self._loop = asyncio.get_running_loop()
        self._connect_event = asyncio.Event()
        self._connect_error = None
        self._auth_failed = False
        self._status = AdapterStatus.CONNECTING

        ssl_ctx = self._build_ssl_context()
        client = self._client_factory(client_id)
        client.on_connect = self._handle_connect
        client.on_disconnect = self._handle_disconnect
        client.on_message = self._handle_message

        if username:
            client.username_pw_set(str(username), password)

        if ssl_ctx is not None:
            client.tls_set_context(ssl_ctx)
            if not bool(self.config.get("verify_tls", True)):
                client.tls_insecure_set(True)

        self._client = client
        try:
            await asyncio.to_thread(client.connect, host, port, keepalive)
            client.loop_start()
            await asyncio.wait_for(self._connect_event.wait(), timeout=timeout)
        except Exception as exc:
            self._status = AdapterStatus.ERROR
            self._last_error = str(exc)
            await self.disconnect(preserve_error=True)
            if isinstance(exc, MqttAdapterError):
                raise
            raise MqttAdapterError(f"Failed to connect to MQTT broker {host}:{port}: {exc}") from exc

        if self._connect_error is not None:
            err = self._connect_error
            await self.disconnect(preserve_error=True)
            raise err

    async def disconnect(self, *, preserve_error: bool = False) -> None:
        if not preserve_error:
            self._status = AdapterStatus.STOPPED
        client = self._client
        self._client = None
        if client is not None:
            try:
                await asyncio.to_thread(client.disconnect)
            except Exception:
                pass
            try:
                await asyncio.to_thread(client.loop_stop)
            except Exception:
                pass

    def is_connected(self) -> bool:
        return self._client is not None and self._status == AdapterStatus.CONNECTED

    async def _publish_json(
        self,
        topic: str,
        payload: dict[str, Any],
        *,
        qos: int = 1,
        retain: bool = False,
        timeout: float = 5.0,
    ) -> None:
        if not self.is_connected() or self._client is None:
            raise MqttAdapterError("MQTT client is not connected")

        encoded = json.dumps(payload, separators=(",", ":"))
        client = self._client

        def _sync_publish() -> None:
            info = client.publish(topic, payload=encoded, qos=qos, retain=retain)
            rc = getattr(info, "rc", mqtt.MQTT_ERR_SUCCESS)
            if rc != mqtt.MQTT_ERR_SUCCESS:
                raise MqttAdapterError(f"MQTT publish returned error code {rc}")
            info.wait_for_publish(timeout=timeout)
            if hasattr(info, "is_published") and not info.is_published():
                raise MqttAdapterError("MQTT QoS 1 PUBACK timed out")

        await asyncio.to_thread(_sync_publish)
        self._tx_count += 1

    async def send_telemetry(self, event: UnifiedTelemetryEvent) -> PublishResult:
        if not self.is_connected():
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.BUFFERED,
                protocol_ack=False,
                error="MQTT client disconnected",
            )

        payload = event.to_cloud_payload()
        if bool(self.config.get("include_event_id", False)):
            payload["event_id"] = event.event_id

        timeout = float(self.config.get("publish_timeout_sec", 5.0))
        try:
            await self._publish_json(
                event.mqtt_telemetry_topic(),
                payload,
                qos=1,
                retain=False,
                timeout=timeout,
            )
            return PublishResult(
                accepted=True,
                delivery_state=DeliveryState.ACCEPTED,
                protocol_ack=True,
            )
        except Exception as exc:
            self._last_error = str(exc)
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.BUFFERED,
                protocol_ack=False,
                error=str(exc),
            )

    async def publish_raw_telemetry(
        self,
        device_id: str,
        payload: dict[str, Any],
    ) -> PublishResult:
        """Publish an already-formatted buffered telemetry payload preserving original timestamp."""
        if not self.is_connected():
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.BUFFERED,
                protocol_ack=False,
                error="MQTT client disconnected",
            )
        topic = f"localiot/v1/devices/{device_id}/telemetry"
        timeout = float(self.config.get("publish_timeout_sec", 5.0))
        try:
            await self._publish_json(topic, payload, qos=1, retain=False, timeout=timeout)
            return PublishResult(
                accepted=True,
                delivery_state=DeliveryState.ACCEPTED,
                protocol_ack=True,
            )
        except Exception as exc:
            self._last_error = str(exc)
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.BUFFERED,
                protocol_ack=False,
                error=str(exc),
            )

    async def send_heartbeat(self, device_id: str, payload: dict[str, Any]) -> bool:
        """Publish device status/heartbeat message to `localiot/v1/devices/{device_id}/status`."""
        if not self.is_connected():
            return False
        topic = f"localiot/v1/devices/{device_id}/status"
        timeout = float(self.config.get("publish_timeout_sec", 5.0))
        try:
            await self._publish_json(topic, payload, qos=1, retain=False, timeout=timeout)
            return True
        except Exception as exc:
            self._last_error = str(exc)
            logger.warning("Failed to publish heartbeat for %s: %s", device_id, exc)
            return False

    async def subscribe_commands(
        self,
        device_ids: list[str],
        callback: CommandCallback,
    ) -> None:
        self._subscribed_devices = list(dict.fromkeys(device_ids))
        self._command_callback = callback
        if self.is_connected() and self._client is not None:
            for dev_id in self._subscribed_devices:
                await asyncio.to_thread(self._subscribe_device_topics, self._client, dev_id)

    async def send_command_response(self, result: CommandAckResult) -> None:
        iso_ts = result.timestamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        payload: dict[str, Any] = {
            "command_id": result.command_id,
            "device_id": result.device_id,
            "status": result.status.value,
            "message": result.message,
            "response_message": result.message,
            "details": result.details,
            "timestamp": iso_ts,
        }
        timeout = float(self.config.get("publish_timeout_sec", 5.0))
        await self._publish_json(
            result.mqtt_response_topic(),
            payload,
            qos=1,
            retain=False,
            timeout=timeout,
        )
