"""Regression tests for LocalIoTCloud JWT expiry, refresh rotation, concurrency, and AUTH_REQUIRED."""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timedelta, timezone
import json
import logging

import httpx
from sqlalchemy import select

from app.core.config import Settings
from app.core.security import InMemorySecretStore
from app.database.models.base import ConnectionState, ProtocolType
from app.database.models.cloud import CredentialRef
from app.database.models.operations import RuntimeLog
from app.main import create_app


def _make_jwt(exp_dt: datetime, sub: str = "op-1") -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    payload = base64.urlsafe_b64encode(
        json.dumps(
            {
                "sub": sub,
                "type": "access",
                "iat": int(exp_dt.timestamp()) - 900,
                "exp": int(exp_dt.timestamp()),
            }
        ).encode()
    ).decode().rstrip("=")
    return f"{header}.{payload}.sig"


class RotatingPC1Mock:
    """Simulates PC1's exact auth/refresh rotation and discovery contracts."""

    def __init__(self) -> None:
        self.reachable = True
        self.password = "SuperSecretPass!2026"
        self.email = "admin@localiot.com"
        self.active_access_token: str | None = None
        self.active_refresh_token: str | None = None
        self.revoked_refresh_tokens: set[str] = set()
        self.login_calls = 0
        self.refresh_calls = 0
        self.discover_calls = 0
        self.devices: list[dict] = [
            {
                "id": "dev-cloud-1",
                "gateway_id": "gw-cloud-1",
                "code": "VES-3DP-001",
                "name": "Virtual 3D Printer",
                "device_type": "printer_3d",
            }
        ]
        self.sensors: dict[str, list[dict]] = {
            "dev-cloud-1": [
                {"id": "s1", "code": "NOZZLE_TEMP", "name": "Nozzle Temp", "unit": "°C"},
                {"id": "s2", "code": "BED_TEMP", "name": "Bed Temp", "unit": "°C"},
                {"id": "s3", "code": "POWER", "name": "Power", "unit": "W"},
                {"id": "s4", "code": "PRINT_PROGRESS", "name": "Progress", "unit": "%"},
            ]
        }
        self._issue_counter = 0

    def issue_pair(self, expires_in: int = 900) -> tuple[str, str]:
        self._issue_counter += 1
        exp = datetime.now(timezone.utc) + timedelta(seconds=expires_in)
        access = _make_jwt(exp, sub=f"op-{self._issue_counter}")
        refresh = f"rt-opaque-secret-{self._issue_counter}"
        self.active_access_token = access
        self.active_refresh_token = refresh
        return access, refresh

    def expire_access_token_early(self) -> None:
        self.active_access_token = "invalidated-on-server"

    def revoke_all_refresh_tokens(self) -> None:
        if self.active_refresh_token:
            self.revoked_refresh_tokens.add(self.active_refresh_token)
        self.active_refresh_token = None

    def http_factory(self):
        async def _sleep_if_needed() -> None:
            await asyncio.sleep(0)

        def _handler(request: httpx.Request) -> httpx.Response:
            if not self.reachable:
                raise httpx.ConnectError("Simulated PC1 offline", request=request)

            path = request.url.path
            if path == "/health":
                return httpx.Response(404, json={"detail": "Not Found"})
            if path == "/healthz":
                return httpx.Response(200, json={"status": "ok"})

            if path == "/api/v1/auth/login":
                self.login_calls += 1
                body = json.loads(request.content.decode("utf-8"))
                if body.get("email") != self.email or body.get("password") != self.password:
                    return httpx.Response(401, json={"detail": "Invalid email or password"})
                access, refresh = self.issue_pair(expires_in=900)
                return httpx.Response(
                    200,
                    json={
                        "access_token": access,
                        "refresh_token": refresh,
                        "token_type": "bearer",
                        "expires_in": 900,
                        "requires_password_change": False,
                    },
                )

            if path == "/api/v1/auth/refresh":
                self.refresh_calls += 1
                body = json.loads(request.content.decode("utf-8"))
                rt = body.get("refresh_token")
                if not rt or rt in self.revoked_refresh_tokens or rt != self.active_refresh_token:
                    return httpx.Response(401, json={"detail": "Invalid or expired refresh token"})
                # Single-use rotation: old refresh token is immediately invalidated
                self.revoked_refresh_tokens.add(rt)
                access, refresh = self.issue_pair(expires_in=900)
                return httpx.Response(
                    200,
                    json={
                        "access_token": access,
                        "refresh_token": refresh,
                        "token_type": "bearer",
                        "expires_in": 900,
                        "requires_password_change": False,
                    },
                )

            auth_header = request.headers.get("authorization", "")
            if not self.active_access_token or auth_header != f"Bearer {self.active_access_token}":
                return httpx.Response(401, json={"detail": "Invalid or expired access token"})

            if path == "/api/v1/auth/me":
                return httpx.Response(200, json={"email": self.email, "role": "Super Admin"})

            if path == "/api/v1/organizations/":
                self.discover_calls += 1
                return httpx.Response(
                    200,
                    json={
                        "total": 1,
                        "page": 1,
                        "page_size": 50,
                        "total_pages": 1,
                        "items": [{"id": "org-1", "name": "Lab Org", "code": "LAB"}],
                    },
                )
            if path == "/api/v1/organizations/org-1/tenants/":
                return httpx.Response(
                    200,
                    json={
                        "total": 1,
                        "page": 1,
                        "page_size": 50,
                        "total_pages": 1,
                        "items": [{"id": "ten-1", "name": "Lab Tenant", "code": "TEN"}],
                    },
                )
            if path == "/api/v1/tenants/ten-1/projects/":
                return httpx.Response(
                    200,
                    json={
                        "total": 1,
                        "page": 1,
                        "page_size": 50,
                        "total_pages": 1,
                        "items": [{"id": "proj-1", "name": "Lab Project", "code": "PROJ"}],
                    },
                )
            if path == "/api/v1/projects/proj-1/gateways/":
                return httpx.Response(
                    200,
                    json={
                        "total": 1,
                        "page": 1,
                        "page_size": 50,
                        "total_pages": 1,
                        "items": [{"id": "gw-cloud-1", "name": "Lab GW", "code": "GW-1"}],
                    },
                )
            if path == "/api/v1/gateways/gw-cloud-1/devices/":
                return httpx.Response(
                    200,
                    json={
                        "total": len(self.devices),
                        "page": 1,
                        "page_size": 50,
                        "total_pages": 1,
                        "items": self.devices,
                    },
                )
            if path == "/api/v1/devices/":
                return httpx.Response(200, json=self.devices)
            if path == "/api/v1/devices/dev-cloud-1/sensors/":
                return httpx.Response(
                    200,
                    json={
                        "total": len(self.sensors.get("dev-cloud-1", [])),
                        "page": 1,
                        "page_size": 50,
                        "total_pages": 1,
                        "items": self.sensors.get("dev-cloud-1", []),
                    },
                )
            if path.endswith("/capabilities"):
                return httpx.Response(404, json={"detail": "Not found"})
            return httpx.Response(404, json={"detail": f"Not found: {path}"})

        transport = httpx.MockTransport(_handler)
        return lambda verify, timeout: httpx.AsyncClient(transport=transport, timeout=timeout)


async def test_token_rotation_persistence_retry_once_and_no_secrets_in_logs(
    test_settings: Settings,
    secret_store: InMemorySecretStore,
    caplog,
) -> None:
    pc1 = RotatingPC1Mock()
    caplog.set_level(logging.INFO)
    app = create_app(
        settings=test_settings,
        secret_store=secret_store,
        http_client_factory=pc1.http_factory(),
    )

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            conn_resp = await client.post(
                "/api/v1/cloud-connections/",
                json={
                    "name": "PC1 Live",
                    "base_url": "https://150.50.170.2",
                    "verify_tls": False,
                    "username": pc1.email,
                },
            )
            assert conn_resp.status_code == 201
            conn_id = conn_resp.json()["id"]

            auth_resp = await client.post(
                f"/api/v1/cloud-connections/{conn_id}/authenticate",
                json={"email": pc1.email, "password": pc1.password},
            )
            assert auth_resp.status_code == 200
            assert auth_resp.json()["authenticated"] is True
            assert auth_resp.json()["connection_state"] == ConnectionState.CONNECTED.value
            first_access = pc1.active_access_token
            first_refresh = pc1.active_refresh_token

            # Force reactive 401 on first load-devices call
            pc1.expire_access_token_early()
            load1 = await client.post(
                f"/api/v1/runtime/cloud-connections/{conn_id}/load-devices",
                json={},
            )
            assert load1.status_code == 200, load1.text
            assert load1.json()["devices_loaded"] == 1
            assert load1.json()["status"] == "success"
            assert pc1.refresh_calls == 1

            second_access = pc1.active_access_token
            second_refresh = pc1.active_refresh_token
            assert second_access != first_access
            assert second_refresh != first_refresh

            # Verify rotated tokens were persisted immediately to secret store and CredentialRef
            assert (
                secret_store.get_secret("localiotcloud-ves:cloud_connection:bearer_token", conn_id)
                == second_access
            )
            assert (
                secret_store.get_secret("localiotcloud-ves:cloud_connection:refresh_token", conn_id)
                == second_refresh
            )

            # Force reactive 401 again -> must use second_refresh (not stale first_refresh!)
            pc1.expire_access_token_early()
            disc2 = await client.get(f"/api/v1/cloud-connections/{conn_id}/discover")
            assert disc2.status_code == 200, disc2.text
            assert disc2.json()["organizations"][0]["id"] == "org-1"
            assert disc2.json()["tenants"][0]["id"] == "ten-1"
            assert disc2.json()["projects"][0]["id"] == "proj-1"
            assert pc1.refresh_calls == 2
            third_access = pc1.active_access_token
            third_refresh = pc1.active_refresh_token
            assert third_refresh != second_refresh

            # Verify proactive expiry handling when stored JWT exp is in the past
            expired_jwt = _make_jwt(datetime.now(timezone.utc) - timedelta(minutes=5), sub="expired")
            secret_store.set_secret("localiotcloud-ves:cloud_connection:bearer_token", conn_id, expired_jwt)
            app.state.cloud_auth_coordinator.set_tokens(
                conn_id,
                access_token=expired_jwt,
                refresh_token=third_refresh,
                expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
            )
            load2 = await client.post(
                f"/api/v1/runtime/cloud-connections/{conn_id}/load-devices",
                json={},
            )
            assert load2.status_code == 200
            assert pc1.refresh_calls == 3

            # Verify CredentialRef.expires_at is populated and no secret leaked in logs or DB
            async with app.state.session_factory() as session:
                refs = list(
                    (
                        await session.execute(
                            select(CredentialRef).where(CredentialRef.entity_id == conn_id)
                        )
                    )
                    .scalars()
                    .all()
                )
                bearer_ref = next(r for r in refs if r.credential_type == "bearer_token")
                assert bearer_ref.expires_at is not None
                logs = list((await session.execute(select(RuntimeLog))).scalars().all())
                log_dump = json.dumps(
                    [{"msg": r.message, "details": r.details_json} for r in logs]
                )
                for secret_val in (
                    pc1.password,
                    first_access,
                    first_refresh,
                    second_access,
                    second_refresh,
                    third_access,
                    third_refresh,
                    pc1.active_access_token,
                    pc1.active_refresh_token,
                ):
                    assert secret_val and secret_val not in log_dump
                    assert secret_val not in caplog.text


async def test_concurrent_requests_single_flight_refresh_with_rotating_token(
    test_settings: Settings,
    secret_store: InMemorySecretStore,
) -> None:
    pc1 = RotatingPC1Mock()
    app = create_app(
        settings=test_settings,
        secret_store=secret_store,
        http_client_factory=pc1.http_factory(),
    )

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            conn_resp = await client.post(
                "/api/v1/cloud-connections/",
                json={
                    "name": "Concurrent PC1",
                    "base_url": "https://150.50.170.2",
                    "verify_tls": False,
                    "username": pc1.email,
                },
            )
            conn_id = conn_resp.json()["id"]
            await client.post(
                f"/api/v1/cloud-connections/{conn_id}/authenticate",
                json={"email": pc1.email, "password": pc1.password},
            )

            # Force reactive 401 while 6 concurrent discover/load-devices calls fire at once
            pc1.expire_access_token_early()
            results = await asyncio.gather(
                client.get(f"/api/v1/cloud-connections/{conn_id}/discover"),
                client.post(f"/api/v1/runtime/cloud-connections/{conn_id}/load-devices", json={}),
                client.get(f"/api/v1/cloud-connections/{conn_id}/discover"),
                client.post(f"/api/v1/runtime/cloud-connections/{conn_id}/load-devices", json={}),
                client.get(f"/api/v1/cloud-connections/{conn_id}/discover"),
                client.post(f"/api/v1/runtime/cloud-connections/{conn_id}/load-devices", json={}),
            )

            for resp in results:
                assert resp.status_code == 200, resp.text
            # Single-flight lock must perform exactly ONE refresh call so rotated token is never invalidated
            assert pc1.refresh_calls == 1
            assert (
                secret_store.get_secret("localiotcloud-ves:cloud_connection:refresh_token", conn_id)
                == pc1.active_refresh_token
            )


async def test_refresh_rejection_sets_auth_required_distinguishes_empty_and_reauthenticates(
    test_settings: Settings,
    secret_store: InMemorySecretStore,
) -> None:
    pc1 = RotatingPC1Mock()
    app = create_app(
        settings=test_settings,
        secret_store=secret_store,
        http_client_factory=pc1.http_factory(),
    )

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            conn_resp = await client.post(
                "/api/v1/cloud-connections/",
                json={
                    "name": "Reauth PC1",
                    "base_url": "https://150.50.170.2",
                    "verify_tls": False,
                    "username": pc1.email,
                },
            )
            conn_id = conn_resp.json()["id"]
            await client.post(
                f"/api/v1/cloud-connections/{conn_id}/authenticate",
                json={"email": pc1.email, "password": pc1.password},
            )

            # Revoke refresh token on PC1 and invalidate access token
            pc1.expire_access_token_early()
            pc1.revoke_all_refresh_tokens()

            # Failed discovery must NOT return 200 with 0 devices!
            load_fail = await client.post(
                f"/api/v1/runtime/cloud-connections/{conn_id}/load-devices",
                json={},
            )
            assert load_fail.status_code == 401
            assert "Token refresh rejected with HTTP 401" in load_fail.json()["detail"]

            disc_fail = await client.get(f"/api/v1/cloud-connections/{conn_id}/discover")
            assert disc_fail.status_code == 401

            conn_state = (await client.get(f"/api/v1/cloud-connections/{conn_id}")).json()
            assert conn_state["connection_state"] == ConnectionState.AUTH_REQUIRED.value
            assert conn_state["has_secret"] is False
            assert (
                secret_store.get_secret("localiotcloud-ves:cloud_connection:bearer_token", conn_id)
                is None
            )
            assert (
                secret_store.get_secret("localiotcloud-ves:cloud_connection:refresh_token", conn_id)
                is None
            )

            # Reauthenticate via UI backend endpoint -> recovers to CONNECTED
            reauth = await client.post(
                f"/api/v1/cloud-connections/{conn_id}/authenticate",
                json={"email": pc1.email, "password": pc1.password},
            )
            assert reauth.status_code == 200
            assert reauth.json()["authenticated"] is True
            assert reauth.json()["connection_state"] == ConnectionState.CONNECTED.value

            # Successful discovery returning ZERO devices is clearly marked "empty" (200 OK)
            pc1.devices = []
            empty_load = await client.post(
                f"/api/v1/runtime/cloud-connections/{conn_id}/load-devices",
                json={},
            )
            assert empty_load.status_code == 200
            empty_body = empty_load.json()
            assert empty_body["status"] == "empty"
            assert empty_body["devices_loaded"] == 0
            assert "0 devices found" in empty_body["message"]

            # Dashboard HTML exposes Reauthenticate button & modal
            dash = await client.get("/dashboard")
            assert dash.status_code == 200
            assert "Reauthenticate" in dash.text
            assert "reauthModal" in dash.text
            assert "AUTH_REQUIRED" in dash.text


async def test_token_persistence_across_backend_restart(
    test_settings: Settings,
    secret_store: InMemorySecretStore,
) -> None:
    pc1 = RotatingPC1Mock()
    conn_id: str

    # First backend process lifecycle: authenticate & rotate once
    app1 = create_app(
        settings=test_settings,
        secret_store=secret_store,
        http_client_factory=pc1.http_factory(),
    )
    async with app1.router.lifespan_context(app1):
        transport1 = httpx.ASGITransport(app=app1)
        async with httpx.AsyncClient(transport=transport1, base_url="http://testserver") as client1:
            conn_resp = await client1.post(
                "/api/v1/cloud-connections/",
                json={
                    "name": "Restart PC1",
                    "base_url": "https://150.50.170.2",
                    "verify_tls": False,
                    "username": pc1.email,
                },
            )
            conn_id = conn_resp.json()["id"]
            await client1.post(
                f"/api/v1/cloud-connections/{conn_id}/authenticate",
                json={"email": pc1.email, "password": pc1.password},
            )
            pc1.expire_access_token_early()
            load1 = await client1.post(
                f"/api/v1/runtime/cloud-connections/{conn_id}/load-devices",
                json={},
            )
            assert load1.status_code == 200
            assert pc1.refresh_calls == 1

    # Simulate backend restart: brand-new app instance against same SQLite DB & SecretStore
    app2 = create_app(
        settings=test_settings,
        secret_store=secret_store,
        http_client_factory=pc1.http_factory(),
    )
    async with app2.router.lifespan_context(app2):
        transport2 = httpx.ASGITransport(app=app2)
        async with httpx.AsyncClient(transport=transport2, base_url="http://testserver") as client2:
            # Valid rotated token works immediately without re-login
            disc = await client2.get(f"/api/v1/cloud-connections/{conn_id}/discover")
            assert disc.status_code == 200
            assert pc1.refresh_calls == 1

            # Expire access token after restart -> uses persisted rotated refresh token (rt-2 -> rt-3)
            pc1.expire_access_token_early()
            load2 = await client2.post(
                f"/api/v1/runtime/cloud-connections/{conn_id}/load-devices",
                json={},
            )
            assert load2.status_code == 200
            assert pc1.refresh_calls == 2


async def test_provisioned_devices_operate_independently_during_auth_required_and_preserve_config(
    test_settings: Settings,
    secret_store: InMemorySecretStore,
) -> None:
    pc1 = RotatingPC1Mock()
    device_telemetry_received: list[dict] = []

    def _device_http_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/health":
            return httpx.Response(404, json={"detail": "Not Found"})
        if request.headers.get("x-device-key") != "device-key-secret-123":
            return httpx.Response(401, json={"detail": "Bad device key"})
        if request.url.path.endswith("/heartbeat"):
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path.endswith("/telemetry"):
            body = json.loads(request.content.decode("utf-8"))
            device_telemetry_received.append(body)
            return httpx.Response(
                202,
                json={"status": "Accepted", "event_id": body.get("event_id")},
            )
        return httpx.Response(404)

    device_transport = httpx.MockTransport(_device_http_handler)
    app = create_app(
        settings=test_settings,
        secret_store=secret_store,
        http_client_factory=pc1.http_factory(),
        adapter_http_client_factory=lambda verify, timeout: httpx.AsyncClient(
            transport=device_transport, timeout=timeout
        ),
    )

    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            conn_resp = await client.post(
                "/api/v1/cloud-connections/",
                json={
                    "name": "Device Independence PC1",
                    "base_url": "https://150.50.170.2",
                    "verify_tls": False,
                    "username": pc1.email,
                },
            )
            conn_id = conn_resp.json()["id"]
            await client.post(
                f"/api/v1/cloud-connections/{conn_id}/authenticate",
                json={"email": pc1.email, "password": pc1.password},
            )

            # Import cloud device and configure HTTP northbound with device-specific API key
            load_resp = await client.post(
                f"/api/v1/runtime/cloud-connections/{conn_id}/load-devices",
                json={},
            )
            assert load_resp.status_code == 200
            dev_id = load_resp.json()["instances"][0]["device_id"]

            await client.put(
                f"/api/v1/runtime/devices/{dev_id}/config",
                json={
                    "northbound_protocol": ProtocolType.HTTP.value,
                    "sampling_interval_sec": 1.0,
                    "seed": 42,
                    "http_base_url": "https://150.50.170.2",
                    "verify_tls": False,
                },
            )
            await client.put(
                f"/api/v1/runtime/devices/{dev_id}/credentials",
                json={"device_api_key": "device-key-secret-123"},
            )

            # Force operator cloud session into AUTH_REQUIRED
            pc1.expire_access_token_early()
            pc1.revoke_all_refresh_tokens()
            fail_disc = await client.get(f"/api/v1/cloud-connections/{conn_id}/discover")
            assert fail_disc.status_code == 401
            conn_info = (await client.get(f"/api/v1/cloud-connections/{conn_id}")).json()
            assert conn_info["connection_state"] == ConnectionState.AUTH_REQUIRED.value

            # Previously provisioned device STILL starts and publishes using device API key!
            start_resp = await client.post(f"/api/v1/runtime/devices/{dev_id}/start")
            assert start_resp.status_code == 200
            await asyncio.sleep(1.3)
            health = (await client.get(f"/api/v1/runtime/devices/{dev_id}/health")).json()
            assert health["connection_state"] == ConnectionState.CONNECTED.value
            assert health["has_device_api_key"] is True
            assert len(device_telemetry_received) >= 1
            await client.post(f"/api/v1/runtime/devices/{dev_id}/stop")

            # Reauthenticate and reload devices -> existing device config & credentials preserved
            await client.post(
                f"/api/v1/cloud-connections/{conn_id}/authenticate",
                json={"email": pc1.email, "password": pc1.password},
            )
            reload_resp = await client.post(
                f"/api/v1/runtime/cloud-connections/{conn_id}/load-devices",
                json={},
            )
            assert reload_resp.status_code == 200
            inst = reload_resp.json()["instances"][0]
            assert inst["northbound_protocol"] == ProtocolType.HTTP.value
            assert inst["sampling_interval_sec"] == 1.0
            assert inst["seed"] == 42
            assert inst["has_device_api_key"] is True


async def test_modbus_put_accepts_windows_cp1252_degree_symbol_body(api_client) -> None:
    client, _ = api_client
    dev_resp = await client.post(
        "/api/v1/runtime/devices",
        json={
            "cloud_device_id": "mb-cp1252-dev",
            "name": "Virtual Modbus 3D Printer",
            "code": "VES-MB-CP1252",
            "northbound_protocol": "MQTT",
            "southbound_protocol": "MODBUS",
        },
    )
    assert dev_resp.status_code == 201
    dev_id = dev_resp.json()["device_id"]

    payload_text = json.dumps(
        {
            "profile_name": "Virtual Modbus 3D Printer Modbus TCP",
            "host": "150.50.170.1",
            "port": 502,
            "unit_id": 1,
            "poll_interval_sec": 5,
            "timeout_sec": 3,
            "server_enabled": True,
            "read_only": True,
            "register_mappings": [
                {
                    "sensor_code": "NOZZLE_TEMP",
                    "function_code": 3,
                    "register_address": 0,
                    "register_count": 1,
                    "data_type": "uint16",
                    "byte_order": "big",
                    "word_order": "big",
                    "scale": 0.1,
                    "offset": 0,
                    "unit": "\u00b0C",
                    "is_enabled": True,
                }
            ],
        },
        ensure_ascii=False,
    )
    cp1252_bytes = payload_text.encode("cp1252")
    put_resp = await client.put(
        f"/api/v1/runtime/devices/{dev_id}/modbus",
        content=cp1252_bytes,
        headers={"Content-Type": "application/json"},
    )
    assert put_resp.status_code == 200, put_resp.text
    assert put_resp.json()["register_mappings"][0]["unit"] == "°C"
