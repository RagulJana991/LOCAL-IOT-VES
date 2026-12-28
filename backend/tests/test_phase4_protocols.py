"""Unit and integration tests for Phase 4 synchronized HTTP, WebSocket, and CoAP contracts."""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os

import aiohttp
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import httpx
import pytest

from app.core.config import Settings
from app.core.security import InMemorySecretStore
from app.database.models.base import ConnectionState, DeliveryState, ProtocolType, RuntimeStatus
from app.main import create_app
from app.protocols.base import UnifiedTelemetryEvent
from app.protocols.coap.adapter import (
    COAP_CODE_BAD_REQUEST,
    COAP_CODE_CHANGED,
    COAP_CODE_EMPTY,
    COAP_CODE_FORBIDDEN,
    COAP_CODE_UNAUTHORIZED,
    COAP_TYPE_ACK,
    CoapAuthError,
    CoapProtocolAdapter,
    CoapSecurityError,
    decode_coap_packet,
    encode_coap_packet,
)
from app.protocols.http.adapter import HttpAuthError, HttpProtocolAdapter
from app.protocols.websocket.adapter import WebSocketAuthError, WebSocketProtocolAdapter
from tests.conftest import MockCloudState, build_mock_http_factory


async def test_http_adapter_contracts_heartbeat_event_id_and_recoverable_auth() -> None:
    state = {
        "expected_key": "liot_dvc_test.secret",
        "reject_payload": False,
        "transient_503": False,
        "enqueued_flag": True,
        "seen_events": set(),
        "stored": [],
        "heartbeats": [],
    }

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/health":
            return httpx.Response(404, json={"detail": "Not Found"})
        if request.url.path == "/api/v1/devices/dev-http-1/heartbeat":
            if request.headers.get("x-device-key") != state["expected_key"]:
                return httpx.Response(401, json={"detail": "Unauthorized"})
            hb = json.loads(request.content.decode("utf-8"))
            state["heartbeats"].append(hb)
            return httpx.Response(200, json={"status": "ok", "device_id": "dev-http-1"})
        if request.url.path == "/api/v1/devices/dev-http-1/telemetry":
            if request.headers.get("x-device-key") != state["expected_key"]:
                return httpx.Response(401, json={"detail": "Invalid device key"})
            if state["reject_payload"]:
                return httpx.Response(422, json={"detail": "Malformed sensor reading"})
            if state["transient_503"]:
                return httpx.Response(503, json={"detail": "Redis busy"})
            body = json.loads(request.content.decode("utf-8"))
            evt_id = body["event_id"]
            is_dup = evt_id in state["seen_events"]
            if state["enqueued_flag"] and not is_dup:
                state["seen_events"].add(evt_id)
                state["stored"].append(
                    {
                        "sensor_code": body["sensor"],
                        "value": body["value"],
                        "timestamp": body["timestamp"],
                        "event_id": evt_id,
                    }
                )
            return httpx.Response(
                202,
                json={
                    "status": "Accepted",
                    "message": "Telemetry enqueued for downstream processing.",
                    "device_id": "dev-http-1",
                    "sensor_code": body["sensor"],
                    "event_id": evt_id,
                    "stream_id": "1734424200000-0",
                    "timestamp": body["timestamp"],
                    "enqueued": state["enqueued_flag"],
                    "downstream_persisted": False,
                    "duplicate": is_dup,
                },
            )
        if request.url.path == "/api/v1/devices/dev-http-1/telemetry/latest":
            return httpx.Response(200, json=state["stored"])
        return httpx.Response(404, json={"detail": request.url.path})

    transport = httpx.MockTransport(_handler)
    factory = lambda _verify, timeout: httpx.AsyncClient(transport=transport, timeout=timeout)

    insecure = HttpProtocolAdapter(
        {"base_url": "http://150.50.170.2", "api_key": "liot_dvc_test.secret", "verify_tls": True},
        http_client_factory=factory,
    )
    with pytest.raises(HttpAuthError):
        await insecure.connect()

    adapter = HttpProtocolAdapter(
        {
            "base_url": "https://150.50.170.2",
            "device_id": "dev-http-1",
            "api_key": "liot_dvc_test.secret",
            "verify_tls": False,
            "inline_retries": 1,
        },
        http_client_factory=factory,
    )
    await adapter.connect()

    ts = datetime(2026, 12, 18, 6, 0, 0, tzinfo=timezone.utc)
    event = UnifiedTelemetryEvent(
        event_id="evt-stable-1",
        gateway_id="gw-http",
        device_id="dev-http-1",
        sensor_code="NOZZLE_TEMP",
        value=215.4,
        timestamp=ts,
        source_protocol=ProtocolType.HTTP,
    )
    res = await adapter.send_telemetry(event)
    assert res.accepted is True
    assert res.delivery_state == DeliveryState.ACCEPTED
    assert res.enqueued is True
    assert res.downstream_persisted is False
    assert res.duplicate is False
    assert res.stream_id == "1734424200000-0"

    # Retry with same event_id returns duplicate=True cleanly
    res_dup = await adapter.send_telemetry(event)
    assert res_dup.accepted is True
    assert res_dup.duplicate is True

    # Failure between deduplication and Redis enqueue (enqueued=False) must buffer for retry
    state["enqueued_flag"] = False
    event2 = event.model_copy(update={"event_id": "evt-unenqueued-2"})
    res_not_enq = await adapter.send_telemetry(event2)
    assert res_not_enq.accepted is False
    assert res_not_enq.delivery_state == DeliveryState.BUFFERED
    state["enqueued_flag"] = True

    # Heartbeat contract
    hb_ok = await adapter.send_heartbeat(
        "dev-http-1",
        {"protocol": "HTTP", "adapter_state": "CONNECTED", "offline_queue_depth": 1, "messages_sent": 1},
    )
    assert hb_ok is True
    assert state["heartbeats"][0]["protocol"] == "HTTP"
    assert state["heartbeats"][0]["offline_queue_depth"] == 1

    # Downstream verification
    assert await adapter.verify_downstream_telemetry("dev-http-1", "NOZZLE_TEMP", "2026-12-18T06:00:00Z") is True

    # Malformed 422 is permanent
    state["reject_payload"] = True
    res_422 = await adapter.send_telemetry(event2)
    assert res_422.accepted is False
    assert res_422.permanent_error is True
    state["reject_payload"] = False

    # Recoverable 401 retains buffered reading (auth_error=True, permanent_error=False)
    adapter.config["api_key"] = "wrong-key"
    res_401 = await adapter.send_telemetry(event2)
    assert res_401.accepted is False
    assert res_401.auth_error is True
    assert res_401.permanent_error is False
    assert res_401.delivery_state == DeliveryState.BUFFERED
    await adapter.disconnect()


class FakeDeviceWebSocketConn:
    def __init__(self, *, timeout_ack: bool = False, fail_enqueued: bool = False) -> None:
        self.closed = False
        self.close_code = None
        self.sent: list[dict] = []
        self.timeout_ack = timeout_ack
        self.fail_enqueued = fail_enqueued
        self._queue: asyncio.Queue[aiohttp.WSMessage | None] = asyncio.Queue()
        self._queue.put_nowait(
            aiohttp.WSMessage(
                type=aiohttp.WSMsgType.TEXT,
                data=json.dumps(
                    {
                        "type": "connected",
                        "session_id": "wssess-1",
                        "device_id": "dev-ws-1",
                        "server_time": "2026-12-18T06:00:00Z",
                    }
                ),
                extra=None,
            )
        )

    async def send_str(self, data: str) -> None:
        frame = json.loads(data)
        self.sent.append(frame)
        ftype = frame.get("type")
        if ftype == "telemetry" and not self.timeout_ack:
            ack = {
                "type": "telemetry_ack",
                "status": "Accepted",
                "enqueued": not self.fail_enqueued,
                "downstream_persisted": False,
                "duplicate": False,
                "device_id": "dev-ws-1",
                "sensor_code": frame["sensor"],
                "event_id": frame["event_id"],
                "stream_id": "1734424200001-0",
                "timestamp": frame["timestamp"],
            }
            await self._queue.put(
                aiohttp.WSMessage(type=aiohttp.WSMsgType.TEXT, data=json.dumps(ack), extra=None)
            )
        elif ftype == "heartbeat":
            hb_ack = {
                "type": "heartbeat_ack",
                "status": "ok",
                "device_id": "dev-ws-1",
                "seq": frame["seq"],
                "server_time": "2026-12-18T06:00:01Z",
            }
            await self._queue.put(
                aiohttp.WSMessage(type=aiohttp.WSMsgType.TEXT, data=json.dumps(hb_ack), extra=None)
            )

    async def close(self) -> None:
        self.closed = True
        await self._queue.put(None)

    def __aiter__(self):
        return self

    async def __anext__(self) -> aiohttp.WSMessage:
        item = await self._queue.get()
        if item is None:
            raise StopAsyncIteration
        return item


async def test_websocket_adapter_ticket_bootstrap_and_pc1_frame_protocol() -> None:
    def _ticket_http_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/devices/dev-ws-1/ws-ticket":
            if request.headers.get("x-device-key") != "liot_dvc_ws.secret":
                return httpx.Response(401, json={"detail": "Unauthorized"})
            return httpx.Response(201, json={"ticket": "wstkt_abc123", "expires_in": 30})
        return httpx.Response(404)

    http_factory = lambda _v, t: httpx.AsyncClient(
        transport=httpx.MockTransport(_ticket_http_handler), timeout=t
    )
    fake_ws = FakeDeviceWebSocketConn()
    connected_urls: list[str] = []

    async def _connector(url, *, headers, ssl, timeout):
        connected_urls.append(url)
        assert "api_key=" not in url
        assert "ticket=wstkt_abc123" in url
        assert "/api/v1/telemetry/ws/devices/dev-ws-1" in url
        return fake_ws

    # Bad key rejected at ws-ticket bootstrap
    bad_adapter = WebSocketProtocolAdapter(
        {
            "base_url": "https://150.50.170.2",
            "device_id": "dev-ws-1",
            "api_key": "wrong",
            "verify_tls": False,
        },
        ws_connector=_connector,
        http_client_factory=http_factory,
    )
    with pytest.raises(WebSocketAuthError):
        await bad_adapter.connect()

    adapter = WebSocketProtocolAdapter(
        {
            "base_url": "https://150.50.170.2",
            "device_id": "dev-ws-1",
            "api_key": "liot_dvc_ws.secret",
            "ws_auth_mode": "ticket",
            "verify_tls": False,
            "ack_timeout_sec": 0.4,
        },
        ws_connector=_connector,
        http_client_factory=http_factory,
    )
    await adapter.connect()
    assert adapter._server_session_id == "wssess-1"
    assert len(connected_urls) == 1

    event = UnifiedTelemetryEvent(
        event_id="ws-evt-1",
        gateway_id="gw-ws",
        device_id="dev-ws-1",
        sensor_code="NOZZLE_TEMP",
        value=214.0,
        source_protocol=ProtocolType.WEBSOCKET,
    )
    res = await adapter.send_telemetry(event)
    assert res.accepted is True
    assert res.delivery_state == DeliveryState.ACCEPTED
    assert res.stream_id == "1734424200001-0"
    assert res.downstream_persisted is False

    hb_ok = await adapter.send_heartbeat(
        "dev-ws-1",
        {"offline_queue_depth": 0, "retransmissions": 0, "error_count": 0, "adapter_state": "CONNECTED"},
    )
    assert hb_ok is True

    # Timeout -> BUFFERED + retransmission counter increments
    fake_ws.timeout_ack = True
    res_to = await adapter.send_telemetry(event)
    assert res_to.accepted is False
    assert res_to.delivery_state == DeliveryState.BUFFERED
    assert adapter.retransmission_count == 1
    await adapter.disconnect()


async def test_coap_adapter_https_session_bootstrap_aead_hmac_and_replay_handling() -> None:
    session_key = os.urandom(32)
    session_key_b64 = base64.urlsafe_b64encode(session_key).decode("ascii")
    session_counter = {"count": 0, "seen_nonces": set(), "mode": "accepted"}

    def _coap_http_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/devices/dev-coap-1/coap-session":
            if request.headers.get("x-device-key") != "liot_dvc_coap.secret":
                return httpx.Response(401, json={"detail": "Unauthorized"})
            session_counter["count"] += 1
            return httpx.Response(
                201,
                json={
                    "session_id": f"coapsess_{session_counter['count']}",
                    "session_key": session_key_b64,
                    "device_id": "dev-coap-1",
                    "expires_in": 3600,
                    "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
                    "coap_port": 5683,
                    "resource_uri": "/telemetry",
                    "heartbeat_uri": "/heartbeat",
                    "auth_modes": ["hmac-sha256", "aes-256-gcm"],
                    "dtls_supported": False,
                },
            )
        return httpx.Response(404)

    http_factory = lambda _v, t: httpx.AsyncClient(
        transport=httpx.MockTransport(_coap_http_handler), timeout=t
    )

    async def _mock_exchange(raw_req: bytes, _host: str, port: int, _timeout: float) -> list[bytes]:
        assert port == 5683
        raw_text = raw_req.decode("latin1")
        assert "liot_dvc_" not in raw_text
        assert '"api_key"' not in raw_text

        req = decode_coap_packet(raw_req)
        env = json.loads(req.payload.decode("utf-8"))

        # Verify nonce uniqueness
        nonce = env["nonce"]
        assert nonce not in session_counter["seen_nonces"]
        session_counter["seen_nonces"].add(nonce)

        if "ciphertext" in env:
            aad = f"{env['session_id']}.{env['ts']}.{nonce}".encode("utf-8")
            iv = base64.urlsafe_b64decode(env["iv"] + "=" * ((4 - len(env["iv"]) % 4) % 4))
            ct = base64.urlsafe_b64decode(env["ciphertext"] + "=" * ((4 - len(env["ciphertext"]) % 4) % 4))
            inner = json.loads(AESGCM(session_key).decrypt(iv, ct, aad).decode("utf-8"))
        else:
            msg = f"{env['session_id']}.{env['ts']}.{nonce}.{env['payload']}".encode("utf-8")
            expected_sig = hmac.new(session_key, msg, hashlib.sha256).hexdigest()
            assert hmac.compare_digest(expected_sig, env["sig"])
            inner = json.loads(env["payload"])

        behavior = session_counter["mode"]
        if behavior == "transport_ack_only":
            return [encode_coap_packet(msg_type=COAP_TYPE_ACK, code=COAP_CODE_EMPTY, message_id=req.message_id)]
        if behavior == "expired_session":
            session_counter["mode"] = "accepted"
            return [encode_coap_packet(msg_type=COAP_TYPE_ACK, code=COAP_CODE_UNAUTHORIZED, message_id=req.message_id, token=req.token)]
        if behavior == "forbidden":
            return [encode_coap_packet(msg_type=COAP_TYPE_ACK, code=COAP_CODE_FORBIDDEN, message_id=req.message_id, token=req.token)]
        if behavior == "bad_request":
            return [encode_coap_packet(msg_type=COAP_TYPE_ACK, code=COAP_CODE_BAD_REQUEST, message_id=req.message_id, token=req.token)]
        return [
            encode_coap_packet(
                msg_type=COAP_TYPE_ACK,
                code=COAP_CODE_CHANGED,
                message_id=req.message_id,
                token=req.token,
                payload=json.dumps(
                    {
                        "status": "Accepted",
                        "enqueued": True,
                        "downstream_persisted": False,
                        "duplicate": False,
                        "event_id": inner.get("event_id"),
                        "stream_id": "1734424200002-0",
                    }
                ).encode("utf-8"),
            )
        ]

    # Mode B: session_aead (AES-256-GCM)
    adapter = CoapProtocolAdapter(
        {
            "base_url": "https://150.50.170.2",
            "device_id": "dev-coap-1",
            "api_key": "liot_dvc_coap.secret",
            "coap_auth_mode": "session_aead",
            "verify_tls": False,
            "max_retransmissions": 1,
        },
        exchange_fn=_mock_exchange,
        http_client_factory=http_factory,
    )
    await adapter.connect()
    assert session_counter["count"] == 1

    event = UnifiedTelemetryEvent(
        event_id="coap-evt-1",
        gateway_id="gw-coap",
        device_id="dev-coap-1",
        sensor_code="NOZZLE_TEMP",
        value=211.0,
        source_protocol=ProtocolType.COAP,
    )
    res_aead = await adapter.send_telemetry(event)
    assert res_aead.accepted is True
    assert res_aead.delivery_state == DeliveryState.ACCEPTED
    assert res_aead.stream_id == "1734424200002-0"

    assert await adapter.send_heartbeat("dev-coap-1", {"offline_queue_depth": 0}) is True

    # Expired session (4.01) triggers automatic session re-bootstrap & retry
    session_counter["mode"] = "expired_session"
    res_rebootstrapped = await adapter.send_telemetry(event)
    assert res_rebootstrapped.accepted is True
    assert session_counter["count"] == 2

    # Empty transport ACK is NOT application acceptance
    session_counter["mode"] = "transport_ack_only"
    res_ack_only = await adapter.send_telemetry(event)
    assert res_ack_only.accepted is False
    assert res_ack_only.delivery_state == DeliveryState.SENT

    # 4.03 / 4.00 are permanent
    session_counter["mode"] = "forbidden"
    res_forb = await adapter.send_telemetry(event)
    assert res_forb.accepted is False
    assert res_forb.permanent_error is True

    # Mode A: session_hmac (HMAC-SHA256)
    session_counter["mode"] = "accepted"
    hmac_adapter = CoapProtocolAdapter(
        {
            "base_url": "https://150.50.170.2",
            "device_id": "dev-coap-1",
            "api_key": "liot_dvc_coap.secret",
            "coap_auth_mode": "session_hmac",
            "verify_tls": False,
        },
        exchange_fn=_mock_exchange,
        http_client_factory=http_factory,
    )
    await hmac_adapter.connect()
    res_hmac = await hmac_adapter.send_telemetry(event)
    assert res_hmac.accepted is True

    # Missing/bad key fails bootstrap
    bad_coap = CoapProtocolAdapter(
        {"base_url": "https://150.50.170.2", "device_id": "dev-coap-1", "api_key": "wrong", "verify_tls": False},
        exchange_fn=_mock_exchange,
        http_client_factory=http_factory,
    )
    with pytest.raises(CoapAuthError):
        await bad_coap.connect()

    # Plaintext HTTP bootstrap rejected when verify_tls=True
    insecure_coap = CoapProtocolAdapter(
        {"base_url": "http://150.50.170.2", "device_id": "dev-coap-1", "api_key": "liot_dvc_coap.secret", "verify_tls": True},
        exchange_fn=_mock_exchange,
        http_client_factory=http_factory,
    )
    with pytest.raises(CoapSecurityError):
        await insecure_coap.connect()

    await adapter.disconnect()
    await hmac_adapter.disconnect()


async def test_runtime_retains_outbox_on_recoverable_auth_and_preserves_event_id_on_retry(tmp_path) -> None:
    db_file = tmp_path / "phase4_recoverable_auth.db"
    templates_dir = tmp_path / "templates"
    templates_dir.mkdir()
    settings = Settings(
        env="test",
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        templates_dir=templates_dir,
        default_sampling_interval_sec=1.0,
        mqtt_reconnect_min_delay_sec=0.2,
        mqtt_reconnect_max_delay_sec=0.5,
        log_level="WARNING",
    )
    secret_store = InMemorySecretStore()
    mock_cloud = MockCloudState()

    cloud_state = {"expected_key": "liot_dvc_good.secret", "ingested": []}

    def _http_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/health":
            return httpx.Response(404)
        if request.url.path == "/api/v1/devices/http-rec-1/heartbeat":
            if request.headers.get("x-device-key") != cloud_state["expected_key"]:
                return httpx.Response(401, json={"detail": "Unauthorized"})
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/api/v1/devices/http-rec-1/telemetry":
            if request.headers.get("x-device-key") != cloud_state["expected_key"]:
                return httpx.Response(401, json={"detail": "Rotated key"})
            body = json.loads(request.content.decode("utf-8"))
            cloud_state["ingested"].append(body)
            return httpx.Response(
                202,
                json={
                    "status": "Accepted",
                    "message": "Enqueued",
                    "device_id": "http-rec-1",
                    "sensor_code": body["sensor"],
                    "event_id": body["event_id"],
                    "stream_id": "1734424200003-0",
                    "enqueued": True,
                    "downstream_persisted": False,
                    "duplicate": False,
                },
            )
        return httpx.Response(404)

    http_transport = httpx.MockTransport(_http_handler)
    app = create_app(
        settings=settings,
        secret_store=secret_store,
        http_client_factory=build_mock_http_factory(mock_cloud),
        adapter_http_client_factory=lambda _v, t: httpx.AsyncClient(transport=http_transport, timeout=t),
    )

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            await client.post(
                "/api/v1/runtime/devices",
                json={
                    "cloud_device_id": "http-rec-1",
                    "name": "HTTP Recoverable",
                    "code": "HTTP-REC-1",
                    "northbound_protocol": "HTTP",
                    "http_base_url": "https://150.50.170.2",
                    "verify_tls": False,
                    "device_api_key": "stale-key",
                    "sampling_interval_sec": 1.0,
                },
            )
            await client.post("/api/v1/runtime/devices/http-rec-1/start")

            # Wait for samples to accumulate in outbox while auth fails (AUTH_FAILED)
            for _ in range(25):
                telem = (await client.get("/api/v1/runtime/devices/http-rec-1/telemetry")).json()
                if telem["outbox"]["queue_depth"] >= 4:
                    break
                await asyncio.sleep(0.1)

            telem = (await client.get("/api/v1/runtime/devices/http-rec-1/telemetry")).json()
            assert telem["connection_state"] == ConnectionState.AUTH_FAILED.value
            assert telem["runtime_status"] == RuntimeStatus.RUNNING.value
            assert telem["outbox"]["queue_depth"] >= 4
            assert telem["outbox"]["dead_letter_count"] == 0
            buffered_pairs = {(m["event_id"], m["payload_json"]["timestamp"]) for m in telem["pending_messages"]}

            # Fix device API key and verify buffered readings drain with original event_id + timestamp!
            await client.put(
                "/api/v1/runtime/devices/http-rec-1/credentials",
                json={"device_api_key": "liot_dvc_good.secret"},
            )
            for _ in range(30):
                telem_after = (await client.get("/api/v1/runtime/devices/http-rec-1/telemetry")).json()
                if (
                    telem_after["connection_state"] == ConnectionState.CONNECTED.value
                    and telem_after["outbox"]["queue_depth"] == 0
                ):
                    break
                await asyncio.sleep(0.1)

            assert telem_after["connection_state"] == ConnectionState.CONNECTED.value
            assert telem_after["outbox"]["queue_depth"] == 0
            ingested_pairs = {(item["event_id"], item["timestamp"]) for item in cloud_state["ingested"]}
            assert buffered_pairs.issubset(ingested_pairs)
