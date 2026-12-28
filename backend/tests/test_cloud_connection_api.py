"""Integration tests for FastAPI skeleton, templates, protocols, and Cloud Connection Manager."""

from __future__ import annotations

from app.database.models.base import ConnectionState


async def test_health_system_info_protocols_and_templates(api_client) -> None:
    client, _ = api_client

    health_resp = await client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["status"] == "ok"
    assert health_resp.json()["database"] == "ok"

    info_resp = await client.get("/api/v1/system/info")
    assert info_resp.status_code == 200
    info = info_resp.json()
    assert info["host"] == "127.0.0.1"
    assert info["port"] == 8090
    assert info["protocol_count"] == 11
    assert info["template_count"] == 5

    proto_resp = await client.get("/api/v1/protocols")
    assert proto_resp.status_code == 200
    assert len(proto_resp.json()) == 11

    tpl_resp = await client.get("/api/v1/templates")
    assert tpl_resp.status_code == 200
    codes = {t["code"] for t in tpl_resp.json()}
    assert codes == {"esp32", "raspberry_pi", "plc", "industrial_motor", "energy_meter"}


async def test_cloud_connection_crud_test_auth_and_discover(
    api_client,
    secret_store,
    mock_cloud_state,
    tmp_path,
) -> None:
    client, _ = api_client

    ca_cert = tmp_path / "cloud-ca.pem"
    ca_cert.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", encoding="utf-8")

    create_resp = await client.post(
        "/api/v1/cloud-connections/",
        json={
            "name": "LocalIoTCloud PC1",
            "base_url": "https://pc1.localiot.lan:443",
            "verify_tls": True,
            "ca_cert_path": str(ca_cert),
            "auth_mode": "bearer",
            "username": "operator@localiot",
            "secret": "initial-secret-token",
            "is_default": True,
        },
    )
    assert create_resp.status_code == 201
    created = create_resp.json()
    conn_id = created["id"]
    assert created["has_secret"] is True
    assert "initial-secret-token" not in create_resp.text
    assert created["mqtt_broker_host"] == "pc1.localiot.lan"
    assert created["mqtt_broker_port"] == 8883

    # Test reachability & TLS verification
    test_resp = await client.post(f"/api/v1/cloud-connections/{conn_id}/test")
    assert test_resp.status_code == 200
    test_body = test_resp.json()
    assert test_body["reachable"] is True
    assert test_body["tls_verified"] is True
    assert test_body["connection_state"] == ConnectionState.CONNECTED.value
    assert mock_cloud_state.last_verify == str(ca_cert.resolve())

    # Authenticate with username/password and store returned token in secret store
    auth_resp = await client.post(
        f"/api/v1/cloud-connections/{conn_id}/authenticate",
        json={"username": "operator@localiot", "password": "operator-password"},
    )
    assert auth_resp.status_code == 200
    assert auth_resp.json()["authenticated"] is True
    assert (
        secret_store.get_secret("localiotcloud-ves:cloud_connection:bearer_token", conn_id)
        == "valid-cloud-token"
    )

    # Discover orgs, tenants, projects using stored bearer token
    disc_resp = await client.get(f"/api/v1/cloud-connections/{conn_id}/discover")
    assert disc_resp.status_code == 200
    disc = disc_resp.json()
    assert disc["warnings"] == []
    assert disc["organizations"][0]["id"] == "org-1"
    assert disc["tenants"][0]["id"] == "ten-1"
    assert disc["projects"][0]["id"] == "proj-1"

    # Simulate cloud going offline
    mock_cloud_state.reachable = False
    offline_resp = await client.post(f"/api/v1/cloud-connections/{conn_id}/test")
    assert offline_resp.status_code == 200
    assert offline_resp.json()["reachable"] is False
    assert offline_resp.json()["connection_state"] == ConnectionState.UNREACHABLE.value

    # Delete connection and verify keyring cleanup
    del_resp = await client.delete(f"/api/v1/cloud-connections/{conn_id}")
    assert del_resp.status_code == 204
    assert (
        secret_store.get_secret("localiotcloud-ves:cloud_connection:bearer_token", conn_id)
        is None
    )


async def test_cloud_connection_rejects_missing_ca_cert(api_client, tmp_path) -> None:
    client, _ = api_client
    resp = await client.post(
        "/api/v1/cloud-connections/",
        json={
            "name": "Bad CA",
            "base_url": "https://pc1.localiot.lan",
            "verify_tls": True,
            "ca_cert_path": str(tmp_path / "does-not-exist.pem"),
        },
    )
    assert resp.status_code == 422
