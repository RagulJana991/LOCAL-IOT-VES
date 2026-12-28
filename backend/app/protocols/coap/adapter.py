"""Authenticated CoAP northbound adapter with HTTPS session bootstrap and AES-GCM / HMAC protection."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import logging
import os
import struct
import time
from typing import Any, Awaitable, Callable
from urllib.parse import urlparse
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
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
from app.protocols.http.adapter import HttpAdapterClientFactory, _default_http_client_factory


logger = logging.getLogger(__name__)

# RFC 7252 CoAP constants
COAP_TYPE_CON = 0
COAP_TYPE_NON = 1
COAP_TYPE_ACK = 2
COAP_TYPE_RST = 3

COAP_CODE_EMPTY = (0, 0)
COAP_CODE_GET = (0, 1)
COAP_CODE_POST = (0, 2)
COAP_CODE_CREATED = (2, 1)
COAP_CODE_DELETED = (2, 2)
COAP_CODE_VALID = (2, 3)
COAP_CODE_CHANGED = (2, 4)
COAP_CODE_CONTENT = (2, 5)
COAP_CODE_BAD_REQUEST = (4, 0)
COAP_CODE_UNAUTHORIZED = (4, 1)
COAP_CODE_FORBIDDEN = (4, 3)
COAP_CODE_NOT_FOUND = (4, 4)
COAP_CODE_INTERNAL_ERROR = (5, 0)
COAP_CODE_SERVICE_UNAVAILABLE = (5, 3)

COAP_OPT_URI_PATH = 11
COAP_OPT_CONTENT_FORMAT = 12
COAP_CONTENT_FORMAT_JSON = 50


class CoapAdapterError(Exception):
    """Base error raised by CoapProtocolAdapter."""


class CoapSecurityError(CoapAdapterError):
    """Raised when attempting to transmit reusable credentials over unprotected UDP."""


class CoapAuthError(CoapAdapterError):
    """Raised on CoAP session bootstrap or 4.01/4.03 authentication failures."""


@dataclass(slots=True)
class CoapSession:
    """Ephemeral CoAP session bootstrapped over HTTPS `/coap-session`."""

    session_id: str
    session_key: bytes
    device_id: str
    expires_at: datetime
    coap_port: int = 5683
    resource_uri: str = "/telemetry"
    heartbeat_uri: str = "/heartbeat"
    auth_modes: tuple[str, ...] = ("hmac-sha256", "aes-256-gcm")

    def is_expiring(self, margin_seconds: float = 60.0) -> bool:
        return datetime.now(timezone.utc) + timedelta(seconds=margin_seconds) >= self.expires_at


@dataclass(slots=True)
class CoapPacket:
    """Decoded RFC 7252 CoAP message."""

    msg_type: int
    code_class: int
    code_detail: int
    message_id: int
    token: bytes = b""
    payload: bytes = b""

    @property
    def code_tuple(self) -> tuple[int, int]:
        return (self.code_class, self.code_detail)

    @property
    def code_str(self) -> str:
        return f"{self.code_class}.{self.code_detail:02d}"


def _b64url_decode(value: str) -> bytes:
    padded = value + ("=" * ((4 - len(value) % 4) % 4))
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _encode_option(delta: int, value: bytes) -> bytes:
    def _nibble_and_ext(val: int) -> tuple[int, bytes]:
        if val < 13:
            return val, b""
        if val < 269:
            return 13, struct.pack("!B", val - 13)
        return 14, struct.pack("!H", val - 269)

    d_nib, d_ext = _nibble_and_ext(delta)
    l_nib, l_ext = _nibble_and_ext(len(value))
    return struct.pack("!B", (d_nib << 4) | l_nib) + d_ext + l_ext + value


def encode_coap_packet(
    *,
    msg_type: int,
    code: tuple[int, int],
    message_id: int,
    token: bytes = b"",
    uri_path: str = "",
    content_format: int | None = None,
    payload: bytes = b"",
) -> bytes:
    """Encode an RFC 7252 CoAP packet."""
    first_byte = (1 << 6) | ((msg_type & 0x03) << 4) | (len(token) & 0x0F)
    code_byte = ((code[0] & 0x07) << 5) | (code[1] & 0x1F)
    parts = [struct.pack("!BBH", first_byte, code_byte, message_id & 0xFFFF), token]

    options: list[tuple[int, bytes]] = []
    for segment in [p for p in uri_path.strip("/").split("/") if p]:
        options.append((COAP_OPT_URI_PATH, segment.encode("utf-8")))
    if content_format is not None:
        encoded_cf = b"" if content_format == 0 else struct.pack("!B", content_format)
        options.append((COAP_OPT_CONTENT_FORMAT, encoded_cf))

    options.sort(key=lambda item: item[0])
    prev_opt = 0
    for opt_num, opt_val in options:
        parts.append(_encode_option(opt_num - prev_opt, opt_val))
        prev_opt = opt_num

    if payload:
        parts.append(b"\xff")
        parts.append(payload)
    return b"".join(parts)


def decode_coap_packet(raw: bytes) -> CoapPacket:
    """Decode an RFC 7252 CoAP binary packet."""
    if len(raw) < 4:
        raise ValueError("CoAP packet shorter than 4-byte header")
    first_byte, code_byte, message_id = struct.unpack("!BBH", raw[:4])
    msg_type = (first_byte >> 4) & 0x03
    tkl = first_byte & 0x0F
    code_class = (code_byte >> 5) & 0x07
    code_detail = code_byte & 0x1F

    idx = 4
    if len(raw) < idx + tkl:
        raise ValueError("Truncated CoAP token")
    token = raw[idx : idx + tkl]
    idx += tkl

    def _read_ext(nib: int, pos: int) -> tuple[int, int]:
        if nib < 13:
            return nib, pos
        if nib == 13:
            if pos >= len(raw):
                raise ValueError("Truncated CoAP option ext8")
            return 13 + raw[pos], pos + 1
        if nib == 14:
            if pos + 2 > len(raw):
                raise ValueError("Truncated CoAP option ext16")
            return 269 + struct.unpack("!H", raw[pos : pos + 2])[0], pos + 2
        raise ValueError("Invalid CoAP option nibble 15")

    payload = b""
    while idx < len(raw):
        byte = raw[idx]
        idx += 1
        if byte == 0xFF:
            payload = raw[idx:]
            break
        d_nib = (byte >> 4) & 0x0F
        l_nib = byte & 0x0F
        _, idx = _read_ext(d_nib, idx)
        opt_len, idx = _read_ext(l_nib, idx)
        idx += opt_len
        if idx > len(raw):
            raise ValueError("Truncated CoAP option value")

    return CoapPacket(
        msg_type=msg_type,
        code_class=code_class,
        code_detail=code_detail,
        message_id=message_id,
        token=token,
        payload=payload,
    )


def _assert_no_plaintext_credentials(raw_json: str) -> None:
    lowered = raw_json.lower()
    for forbidden in ('"api_key"', '"x_device_key"', '"password"', '"secret"', "liot_dvc_"):
        if forbidden in lowered:
            raise CoapSecurityError(
                f"Refusing to include reusable credential marker ({forbidden}) in UDP CoAP packet"
            )


CoapExchangeFn = Callable[[bytes, str, int, float], Awaitable[list[bytes]]]


class CoapProtocolAdapter(BaseProtocolAdapter):
    """Protected CoAP (UDP 5683) adapter using HTTPS `/coap-session` bootstrap and AES-GCM/HMAC."""

    protocol = ProtocolType.COAP
    direction = ProtocolDirection.NORTHBOUND

    def __init__(
        self,
        config: dict[str, Any] | None = None,
        *,
        exchange_fn: CoapExchangeFn | None = None,
        http_client_factory: HttpAdapterClientFactory | None = None,
    ) -> None:
        super().__init__(config)
        self._operational = True
        self._exchange_fn: CoapExchangeFn | None = exchange_fn or self.config.get("exchange_fn")
        self._http_client_factory: HttpAdapterClientFactory = (
            http_client_factory
            or self.config.get("http_client_factory")
            or _default_http_client_factory
        )
        self._session: CoapSession | None = None
        self._msg_counter: int = int.from_bytes(os.urandom(2), "big")

    def capabilities(self) -> frozenset[ProtocolCapability]:
        return frozenset(
            {
                ProtocolCapability.TELEMETRY_PUBLISH,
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

    def _host(self) -> str:
        explicit = str(self.config.get("coap_host") or self.config.get("broker_host") or "").strip()
        if explicit:
            return explicit
        base_url = self._base_url()
        if base_url:
            parsed = urlparse(base_url)
            if parsed.hostname:
                return parsed.hostname
        return ""

    def _port(self) -> int:
        if self.config.get("coap_port"):
            return int(self.config["coap_port"])
        if self._session is not None:
            return int(self._session.coap_port)
        return 5683

    def _auth_mode(self) -> str:
        raw = str(self.config.get("coap_auth_mode") or "session_aead").strip().lower()
        if raw in ("session_aead", "aes-256-gcm", "aead"):
            return "session_aead"
        if raw in ("session_hmac", "hmac-sha256", "hmac"):
            return "session_hmac"
        raise CoapAdapterError(f"Unsupported CoAP session mode '{raw}'")

    def _resolve_verify(self) -> bool | str:
        verify_tls = bool(self.config.get("verify_tls", True))
        if not verify_tls:
            return False
        ca_cert_path = self.config.get("ca_cert_path")
        if ca_cert_path:
            return str(SecurityManager.validate_ca_cert_path(str(ca_cert_path)))
        return True

    async def _bootstrap_session(self) -> CoapSession:
        base_url = self._base_url()
        device_id = str(self.config.get("device_id") or "").strip()
        api_key = self.config.get("api_key") or self.config.get("device_api_key")
        if not base_url:
            raise CoapAdapterError("HTTPS base_url is required to bootstrap CoAP ephemeral session")
        if not device_id:
            raise CoapAdapterError("device_id is required to bootstrap CoAP ephemeral session")
        if not api_key:
            self._auth_failed = True
            raise CoapAuthError("Device API key (X-Device-Key) is not provisioned")
        if base_url.startswith("http://") and bool(self.config.get("verify_tls", True)):
            if not bool(self.config.get("allow_insecure_http", False)):
                self._auth_failed = True
                raise CoapSecurityError("Refusing to send X-Device-Key over unencrypted HTTP")

        verify = self._resolve_verify()
        timeout = min(60.0, max(1.0, float(self.config.get("timeout_seconds", 10.0))))
        url = f"{base_url}{self._api_prefix()}/devices/{device_id}/coap-session"

        async with self._http_client_factory(verify, timeout) as client:
            try:
                resp = await client.post(url, headers={"X-Device-Key": str(api_key)})
            except (httpx.ConnectError, httpx.TimeoutException) as exc:
                raise CoapAdapterError(f"HTTPS /coap-session unreachable: {exc}") from exc
            except httpx.HTTPError as exc:
                raise CoapAdapterError(f"HTTPS /coap-session request failed: {exc}") from exc

        if resp.status_code in (401, 403):
            self._auth_failed = True
            raise CoapAuthError(f"CoAP session bootstrap rejected (HTTP {resp.status_code})")
        if resp.status_code >= 400:
            raise CoapAdapterError(
                f"CoAP session bootstrap failed (HTTP {resp.status_code}): {resp.text[:200]}"
            )

        data = resp.json()
        session_id = str(data.get("session_id") or "")
        session_key_b64 = str(data.get("session_key") or "")
        if not session_id or not session_key_b64:
            raise CoapAdapterError("CoAP session response missing session_id or session_key")

        key_bytes = _b64url_decode(session_key_b64)
        expires_at_raw = data.get("expires_at")
        if expires_at_raw:
            exp_txt = str(expires_at_raw).replace("Z", "+00:00")
            expires_at = datetime.fromisoformat(exp_txt)
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
        else:
            expires_in = int(data.get("expires_in", 3600))
            expires_at = datetime.now(timezone.utc) + timedelta(seconds=expires_in)

        session = CoapSession(
            session_id=session_id,
            session_key=key_bytes,
            device_id=device_id,
            expires_at=expires_at,
            coap_port=int(data.get("coap_port") or self.config.get("coap_port") or 5683),
            resource_uri=str(data.get("resource_uri") or self.config.get("coap_path") or "/telemetry"),
            heartbeat_uri=str(data.get("heartbeat_uri") or "/heartbeat"),
            auth_modes=tuple(data.get("auth_modes") or ("hmac-sha256", "aes-256-gcm")),
        )
        self._session = session
        return session

    async def connect(self) -> None:
        host = self._host()
        if not host:
            raise CoapAdapterError("CoAP host (coap_host or base_url) is required")

        self._status = AdapterStatus.CONNECTING
        self._auth_failed = False
        try:
            self._auth_mode()
            await self._bootstrap_session()
            self._status = AdapterStatus.CONNECTED
            self._connected_at = datetime.now(timezone.utc)
            self._last_error = None
        except (CoapAuthError, CoapSecurityError) as exc:
            self._auth_failed = True
            self._status = AdapterStatus.ERROR
            self._last_error = str(exc)
            raise
        except Exception as exc:
            self._status = AdapterStatus.ERROR
            self._last_error = str(exc)
            if isinstance(exc, CoapAdapterError):
                raise
            raise CoapAdapterError(str(exc)) from exc

    async def disconnect(self) -> None:
        self._status = AdapterStatus.STOPPED
        self._session = None

    async def check_readiness(self) -> tuple[bool, str]:
        return self._operational, (
            "Operational (Protected CoAP session_aead/session_hmac over UDP 5683)"
            if self._operational
            else "Implemented on PC2 (HTTPS /coap-session + AES-256-GCM/HMAC); awaiting live PC2-to-PC1 E2E verification"
        )

    def _next_message_id(self) -> int:
        self._msg_counter = (self._msg_counter + 1) & 0xFFFF
        return self._msg_counter

    async def _ensure_active_session(self) -> CoapSession:
        if self._session is None or self._session.is_expiring():
            await self._bootstrap_session()
        assert self._session is not None
        return self._session

    def _protect_payload(self, session: CoapSession, inner_payload: dict[str, Any]) -> bytes:
        inner_json = json.dumps(inner_payload, separators=(",", ":"))
        _assert_no_plaintext_credentials(inner_json)

        ts = int(time.time())
        nonce = uuid.uuid4().hex
        mode = self._auth_mode()

        if mode == "session_aead":
            iv = os.urandom(12)
            aad = f"{session.session_id}.{ts}.{nonce}".encode("utf-8")
            ciphertext = AESGCM(session.session_key).encrypt(iv, inner_json.encode("utf-8"), aad)
            envelope = {
                "session_id": session.session_id,
                "ts": ts,
                "nonce": nonce,
                "iv": _b64url_encode(iv),
                "ciphertext": _b64url_encode(ciphertext),
            }
        else:
            msg = f"{session.session_id}.{ts}.{nonce}.{inner_json}".encode("utf-8")
            sig = hmac.new(session.session_key, msg, hashlib.sha256).hexdigest()
            envelope = {
                "session_id": session.session_id,
                "ts": ts,
                "nonce": nonce,
                "payload": inner_json,
                "sig": sig,
            }

        encoded = json.dumps(envelope, separators=(",", ":"))
        _assert_no_plaintext_credentials(encoded)
        return encoded.encode("utf-8")

    async def _udp_exchange(self, raw_req: bytes, host: str, port: int, timeout: float) -> list[bytes]:
        if self._exchange_fn is not None:
            return await self._exchange_fn(raw_req, host, port, timeout)

        loop = asyncio.get_running_loop()
        responses: list[bytes] = []
        done = asyncio.Event()

        class _Proto(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, _addr) -> None:
                responses.append(data)
                done.set()

            def error_received(self, _exc: Exception) -> None:
                done.set()

        transport, _ = await loop.create_datagram_endpoint(
            _Proto,
            remote_addr=(host, port),
        )
        try:
            transport.sendto(raw_req)
            await asyncio.wait_for(done.wait(), timeout=timeout)
            return responses
        finally:
            transport.close()

    async def _send_protected_post(
        self,
        uri_path: str,
        inner_payload: dict[str, Any],
        *,
        allow_session_refresh: bool = True,
    ) -> tuple[bool, CoapPacket | None, str | None]:
        session = await self._ensure_active_session()
        timeout = min(30.0, max(1.0, float(self.config.get("timeout_seconds", 5.0))))
        max_retries = max(0, min(3, int(self.config.get("max_retransmissions", 2))))

        last_err = "CoAP request timed out"
        transport_ack_only = False
        for attempt in range(max_retries + 1):
            if attempt > 0:
                self._retransmission_count += 1
            msg_id = self._next_message_id()
            token = os.urandom(4)
            protected_body = self._protect_payload(session, inner_payload)
            packet_bytes = encode_coap_packet(
                msg_type=COAP_TYPE_CON,
                code=COAP_CODE_POST,
                message_id=msg_id,
                token=token,
                uri_path=uri_path,
                content_format=COAP_CONTENT_FORMAT_JSON,
                payload=protected_body,
            )
            try:
                raw_frames = await self._udp_exchange(packet_bytes, self._host(), self._port(), timeout)
                self._tx_count += 1
            except asyncio.TimeoutError:
                last_err = "CoAP CON retransmission timeout"
                self._last_error = last_err
                continue
            except Exception as exc:
                last_err = f"CoAP transport error: {exc}"
                self._last_error = last_err
                continue

            app_packet: CoapPacket | None = None
            for raw in raw_frames:
                try:
                    pkt = decode_coap_packet(raw)
                except ValueError:
                    continue
                self._rx_count += 1
                if pkt.msg_type == COAP_TYPE_RST and pkt.message_id == msg_id:
                    last_err = "CoAP peer reset (RST) packet"
                    break
                if pkt.msg_type == COAP_TYPE_ACK and pkt.message_id == msg_id:
                    transport_ack_only = True
                    if pkt.code_tuple != COAP_CODE_EMPTY:
                        app_packet = pkt
                        break
                elif pkt.token == token and pkt.code_tuple != COAP_CODE_EMPTY:
                    app_packet = pkt
                    break

            if app_packet is None:
                if transport_ack_only:
                    return True, None, "CoAP transport ACK received without application response"
                continue

            if app_packet.code_tuple == COAP_CODE_UNAUTHORIZED and allow_session_refresh:
                # Session may have expired on PC1: re-bootstrap once and retry
                self._session = None
                try:
                    session = await self._ensure_active_session()
                except CoapAdapterError as exc:
                    return False, app_packet, str(exc)
                return await self._send_protected_post(
                    uri_path,
                    inner_payload,
                    allow_session_refresh=False,
                )

            return transport_ack_only, app_packet, None

        return transport_ack_only, None, last_err

    async def send_telemetry(self, event: UnifiedTelemetryEvent) -> PublishResult:
        payload = event.to_cloud_payload()
        payload["event_id"] = event.event_id
        return await self.publish_raw_telemetry(event.device_id, payload)

    async def publish_raw_telemetry(
        self,
        device_id: str,
        payload: dict[str, Any],
    ) -> PublishResult:
        if not self.is_connected():
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.BUFFERED,
                protocol_ack=False,
                error="CoAP adapter is disconnected",
            )

        event_id = str(payload.get("event_id") or uuid.uuid4())
        inner_payload = {
            "sensor": payload["sensor"],
            "value": payload["value"],
            "timestamp": payload["timestamp"],
            "event_id": event_id,
        }
        uri = (
            self._session.resource_uri
            if self._session is not None
            else str(self.config.get("coap_path") or "/telemetry")
        )

        try:
            transport_ack_only, app_packet, err = await self._send_protected_post(uri, inner_payload)
        except CoapSecurityError as exc:
            self._last_error = str(exc)
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.FAILED,
                protocol_ack=False,
                permanent_error=True,
                event_id=event_id,
                error=str(exc),
            )
        except CoapAuthError as exc:
            self._auth_failed = True
            self._status = AdapterStatus.ERROR
            self._last_error = str(exc)
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.BUFFERED,
                protocol_ack=False,
                auth_error=True,
                permanent_error=False,
                event_id=event_id,
                error=str(exc),
            )
        except CoapAdapterError as exc:
            self._last_error = str(exc)
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.BUFFERED,
                protocol_ack=False,
                event_id=event_id,
                error=str(exc),
            )

        if app_packet is None:
            self._last_error = err
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.SENT if transport_ack_only else DeliveryState.BUFFERED,
                protocol_ack=transport_ack_only,
                event_id=event_id,
                error=err,
            )

        if app_packet.code_tuple in (COAP_CODE_CHANGED, COAP_CODE_CREATED, (2, 2), COAP_CODE_CONTENT):
            parsed: dict[str, Any] = {}
            if app_packet.payload:
                try:
                    parsed = json.loads(app_packet.payload.decode("utf-8"))
                except Exception:
                    parsed = {}
            app_status = str(parsed.get("status") or "").lower()
            enqueued = bool(parsed.get("enqueued", True))
            downstream_persisted = bool(parsed.get("downstream_persisted", False))
            duplicate = bool(parsed.get("duplicate", False))
            stream_id = parsed.get("stream_id")

            if app_status == "accepted" and (enqueued or duplicate):
                self._last_error = None
                return PublishResult(
                    accepted=True,
                    delivery_state=(
                        DeliveryState.VERIFIED if downstream_persisted else DeliveryState.ACCEPTED
                    ),
                    protocol_ack=True,
                    event_id=str(parsed.get("event_id") or event_id),
                    stream_id=str(stream_id) if stream_id is not None else None,
                    enqueued=enqueued,
                    downstream_persisted=downstream_persisted,
                    duplicate=duplicate,
                )

            self._last_error = f"CoAP response did not confirm acceptance: {parsed or app_packet.code_str}"
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.BUFFERED,
                protocol_ack=True,
                event_id=event_id,
                error=self._last_error,
            )

        if app_packet.code_tuple == COAP_CODE_UNAUTHORIZED:
            # Session/auth failure: retain reading in outbox until session/credential recovers
            self._session = None
            self._auth_failed = True
            self._status = AdapterStatus.ERROR
            self._last_error = f"CoAP auth/session rejected ({app_packet.code_str})"
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.BUFFERED,
                protocol_ack=True,
                auth_error=True,
                permanent_error=False,
                event_id=event_id,
                error=self._last_error,
            )

        if app_packet.code_tuple == COAP_CODE_FORBIDDEN or app_packet.code_class == 4:
            detail = app_packet.payload.decode("utf-8", errors="replace")[:200] if app_packet.payload else ""
            self._last_error = f"CoAP rejected payload ({app_packet.code_str}): {detail}".strip()
            return PublishResult(
                accepted=False,
                delivery_state=DeliveryState.FAILED,
                protocol_ack=True,
                permanent_error=True,
                event_id=event_id,
                error=self._last_error,
            )

        self._last_error = f"CoAP server transient error ({app_packet.code_str})"
        return PublishResult(
            accepted=False,
            delivery_state=DeliveryState.BUFFERED,
            protocol_ack=False,
            event_id=event_id,
            error=self._last_error,
        )

    async def send_heartbeat(self, device_id: str, payload: dict[str, Any]) -> bool:
        """Send protected CoAP POST to `/heartbeat`."""
        if not self.is_connected():
            return False
        uri = (
            self._session.heartbeat_uri
            if self._session is not None
            else str(self.config.get("heartbeat_uri") or "/heartbeat")
        )
        hb_body = {
            "protocol": "COAP",
            "adapter_state": str(payload.get("adapter_state") or self._status.value),
            "offline_queue_depth": int(payload.get("offline_queue_depth", payload.get("queue_depth", 0))),
            "retransmissions": int(payload.get("retransmissions", self._retransmission_count)),
            "error_count": int(payload.get("error_count", 0)),
            "messages_sent": int(payload.get("messages_sent", self._tx_count)),
            "last_error": payload.get("last_error"),
            "timestamp": payload.get("timestamp") or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        try:
            _, app_packet, _ = await self._send_protected_post(uri, hb_body)
            return app_packet is not None and app_packet.code_class == 2
        except Exception as exc:
            self._last_error = str(exc)
            return False
