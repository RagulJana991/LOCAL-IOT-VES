"""Tests for the LocalIoTCloud Virtual Edge Simulator CLI (`app.cli`)."""

from __future__ import annotations

import io
import json

from app.cli import run_cli
from tests.conftest import build_mock_http_factory


async def _invoke(
    argv: list[str],
    *,
    test_settings,
    secret_store,
    mock_cloud_state,
) -> tuple[int, str, str]:
    stdout = io.StringIO()
    stderr = io.StringIO()
    code = await run_cli(
        argv,
        settings=test_settings,
        secret_store=secret_store,
        http_client_factory=build_mock_http_factory(mock_cloud_state),
        stdout=stdout,
        stderr=stderr,
    )
    return code, stdout.getvalue(), stderr.getvalue()


async def test_cli_info_json(test_settings, secret_store, mock_cloud_state) -> None:
    code, out, err = await _invoke(
        ["info", "--json"],
        test_settings=test_settings,
        secret_store=secret_store,
        mock_cloud_state=mock_cloud_state,
    )
    assert code == 0, err
    payload = json.loads(out)
    assert payload["protocol_count"] == 11
    assert payload["template_count"] == 5


async def test_cli_saved_connection_lifecycle_and_discover(
    test_settings,
    secret_store,
    mock_cloud_state,
    tmp_path,
) -> None:
    ca_cert = tmp_path / "localiot-ca.crt"
    ca_cert.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", encoding="utf-8")

    # Create connection
    code, out, err = await _invoke(
        [
            "create-connection",
            "--name",
            "PC1 Cloud",
            "--base-url",
            "https://pc1.localiot.lan:443",
            "--ca-cert",
            str(ca_cert),
            "--username",
            "operator@localiot",
            "--default",
            "--json",
        ],
        test_settings=test_settings,
        secret_store=secret_store,
        mock_cloud_state=mock_cloud_state,
    )
    assert code == 0, err
    created = json.loads(out)
    conn_id = created["id"]

    # List connections
    code, out, err = await _invoke(
        ["list-connections", "--json"],
        test_settings=test_settings,
        secret_store=secret_store,
        mock_cloud_state=mock_cloud_state,
    )
    assert code == 0, err
    listed = json.loads(out)
    assert len(listed) == 1
    assert listed[0]["id"] == conn_id

    # Test reachability & TLS
    code, out, err = await _invoke(
        ["test", "--connection", "PC1 Cloud", "--json"],
        test_settings=test_settings,
        secret_store=secret_store,
        mock_cloud_state=mock_cloud_state,
    )
    assert code == 0, err
    test_payload = json.loads(out)
    assert test_payload["reachable"] is True
    assert test_payload["tls_verified"] is True
    assert mock_cloud_state.last_verify == str(ca_cert.resolve())

    # Authenticate
    code, out, err = await _invoke(
        [
            "auth",
            "--connection",
            "PC1 Cloud",
            "--email",
            "operator@localiot",
            "--password",
            "secret-pass",
            "--json",
        ],
        test_settings=test_settings,
        secret_store=secret_store,
        mock_cloud_state=mock_cloud_state,
    )
    assert code == 0, err
    auth_payload = json.loads(out)
    assert auth_payload["authenticated"] is True

    # Discover (uses default connection when --connection is omitted)
    code, out, err = await _invoke(
        ["discover", "--json"],
        test_settings=test_settings,
        secret_store=secret_store,
        mock_cloud_state=mock_cloud_state,
    )
    assert code == 0, err
    disc = json.loads(out)
    assert disc["warnings"] == []
    assert disc["organizations"][0]["id"] == "org-1"
    assert disc["tenants"][0]["id"] == "ten-1"
    assert disc["projects"][0]["id"] == "proj-1"

    # Delete
    code, out, err = await _invoke(
        ["delete-connection", "PC1 Cloud", "--json"],
        test_settings=test_settings,
        secret_store=secret_store,
        mock_cloud_state=mock_cloud_state,
    )
    assert code == 0, err
    assert json.loads(out)["deleted"] is True


async def test_cli_adhoc_test_auth_and_discover(
    test_settings,
    secret_store,
    mock_cloud_state,
    tmp_path,
) -> None:
    ca_cert = tmp_path / "ca.crt"
    ca_cert.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", encoding="utf-8")

    code, out, err = await _invoke(
        [
            "test",
            "--base-url",
            "https://pc1.localiot.lan:443",
            "--ca-cert",
            str(ca_cert),
            "--json",
        ],
        test_settings=test_settings,
        secret_store=secret_store,
        mock_cloud_state=mock_cloud_state,
    )
    assert code == 0, err
    assert json.loads(out)["reachable"] is True

    code, out, err = await _invoke(
        [
            "discover",
            "--base-url",
            "https://pc1.localiot.lan:443",
            "--ca-cert",
            str(ca_cert),
            "--email",
            "operator@localiot",
            "--password",
            "operator-password",
            "--json",
        ],
        test_settings=test_settings,
        secret_store=secret_store,
        mock_cloud_state=mock_cloud_state,
    )
    assert code == 0, err
    disc = json.loads(out)
    assert disc["connection_id"] == "adhoc"
    assert disc["organizations"][0]["name"] == "Acme Industrial"
    assert disc["tenants"][0]["name"] == "Factory Floor"
    assert disc["projects"][0]["name"] == "Edge Testbed"


async def test_cli_error_cases(
    test_settings,
    secret_store,
    mock_cloud_state,
    tmp_path,
) -> None:
    # Missing CA cert
    code, _, err = await _invoke(
        [
            "test",
            "--base-url",
            "https://pc1.localiot.lan:443",
            "--ca-cert",
            str(tmp_path / "missing.crt"),
        ],
        test_settings=test_settings,
        secret_store=secret_store,
        mock_cloud_state=mock_cloud_state,
    )
    assert code == 1
    assert "not found" in err.lower()

    # Unreachable cloud
    mock_cloud_state.reachable = False
    code, out, _ = await _invoke(
        [
            "test",
            "--base-url",
            "https://pc1.localiot.lan:443",
            "--no-verify-tls",
            "--json",
        ],
        test_settings=test_settings,
        secret_store=secret_store,
        mock_cloud_state=mock_cloud_state,
    )
    assert code == 1
    assert json.loads(out)["reachable"] is False

    # Bad credentials on ad-hoc discover
    mock_cloud_state.reachable = True
    mock_cloud_state.reject_auth = True
    code, _, err = await _invoke(
        [
            "discover",
            "--base-url",
            "https://pc1.localiot.lan:443",
            "--no-verify-tls",
            "--email",
            "operator@localiot",
            "--password",
            "wrong",
            "--json",
        ],
        test_settings=test_settings,
        secret_store=secret_store,
        mock_cloud_state=mock_cloud_state,
    )
    assert code == 1
    assert "error" in json.loads(err)
