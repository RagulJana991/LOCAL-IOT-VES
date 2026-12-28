"""Command-line interface for LocalIoTCloud Virtual Edge Simulator (VES)."""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Sequence
from contextlib import asynccontextmanager
from getpass import getpass
import json
import sys
import time
from typing import Any, TextIO

from pydantic import ValidationError

from app.core.config import Settings, get_settings
from app.core.events import EventBus
from app.core.security import SecretStore, SecurityManager
from app.database.models.base import ConnectionState
from app.database.session import create_engine_and_sessionmaker, init_db
from app.modules.cloud_connection.client import (
    CloudClientAuthError,
    CloudClientError,
    HttpClientFactory,
    LocalIoTCloudClient,
    default_http_client_factory,
)
from app.modules.cloud_connection.schemas import (
    CloudAuthRequest,
    CloudConnectionCreate,
    CloudConnectionRead,
    CloudDiscoveryResult,
    CloudResourceItem,
    CloudTestResult,
)
from app.modules.cloud_connection.service import (
    CloudConnectionError,
    CloudConnectionNotFoundError,
    CloudConnectionService,
)
from app.modules.hardware.templates import load_templates_from_dir
from app.protocols.registry import create_default_registry


class CLIError(Exception):
    """Raised on CLI argument or execution errors."""


def _add_common_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--database-url",
        default=argparse.SUPPRESS,
        help="Override the configured SQLAlchemy database URL.",
    )


def _add_tls_and_target_flags(parser: argparse.ArgumentParser, *, required_base_url: bool = False) -> None:
    parser.add_argument(
        "--base-url",
        required=required_base_url,
        default=None,
        help="LocalIoTCloud base URL (for example https://pc1.localiot.lan:443).",
    )
    parser.add_argument(
        "--api-prefix",
        default="/api/v1",
        help="Cloud API prefix (default: /api/v1).",
    )
    parser.add_argument(
        "--ca-cert",
        default=None,
        help="Path to trusted CA certificate PEM file.",
    )
    parser.add_argument(
        "--no-verify-tls",
        action="store_true",
        help="Disable TLS certificate verification (development only).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="HTTP request timeout in seconds.",
    )


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level CLI argument parser."""
    common = argparse.ArgumentParser(add_help=False)
    _add_common_flags(common)

    parser = argparse.ArgumentParser(
        prog="python -m app.cli",
        description="LocalIoTCloud Virtual Edge Simulator CLI",
        parents=[common],
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser(
        "info",
        parents=[common],
        help="Show simulator configuration, protocol count, and hardware template summary.",
    )

    subparsers.add_parser(
        "list-connections",
        aliases=["connections"],
        parents=[common],
        help="List saved LocalIoTCloud connection profiles.",
    )

    create_parser = subparsers.add_parser(
        "create-connection",
        aliases=["create"],
        parents=[common],
        help="Create a saved LocalIoTCloud connection profile.",
    )
    create_parser.add_argument("--name", required=True, help="Unique profile name.")
    _add_tls_and_target_flags(create_parser, required_base_url=True)
    create_parser.add_argument("--mqtt-host", default=None, help="MQTT broker hostname override.")
    create_parser.add_argument("--mqtt-port", type=int, default=8883, help="MQTT broker port (default: 8883).")
    create_parser.add_argument(
        "--auth-mode",
        choices=("bearer", "api_key", "password"),
        default="bearer",
        help="Cloud authentication mode (default: bearer).",
    )
    create_parser.add_argument("--username", "--email", dest="username", default=None, help="Operator email/username.")
    create_parser.add_argument("--secret", default=None, help="Optional initial token or API key.")
    create_parser.add_argument("--organization-id", default=None, help="Default organization ID.")
    create_parser.add_argument("--tenant-id", default=None, help="Default tenant ID.")
    create_parser.add_argument("--project-id", default=None, help="Default project ID.")
    create_parser.add_argument("--default", action="store_true", help="Mark as the default cloud connection.")

    delete_parser = subparsers.add_parser(
        "delete-connection",
        aliases=["delete"],
        parents=[common],
        help="Delete a saved LocalIoTCloud connection profile.",
    )
    delete_parser.add_argument("connection", help="Connection profile ID or name.")

    test_parser = subparsers.add_parser(
        "test",
        parents=[common],
        help="Probe LocalIoTCloud reachability and TLS certificate verification.",
    )
    test_parser.add_argument("--connection", "-c", default=None, help="Saved connection ID or name.")
    _add_tls_and_target_flags(test_parser)

    auth_parser = subparsers.add_parser(
        "auth",
        aliases=["login"],
        parents=[common],
        help="Authenticate against LocalIoTCloud using credentials or a bearer token.",
    )
    auth_parser.add_argument("--connection", "-c", default=None, help="Saved connection ID or name.")
    _add_tls_and_target_flags(auth_parser)
    auth_parser.add_argument("--email", "--username", dest="principal", default=None, help="Operator email or username.")
    auth_parser.add_argument("--password", default=None, help="Operator password (prompted if omitted).")
    auth_parser.add_argument("--token", default=None, help="Pre-issued bearer token or API key.")
    auth_parser.add_argument("--refresh-token", default=None, help="Optional refresh token.")
    auth_parser.add_argument("--login-path", default="/auth/login", help="Login endpoint path (default: /auth/login).")

    discover_parser = subparsers.add_parser(
        "discover",
        parents=[common],
        help="Discover accessible organizations, tenants, projects, gateways, devices, and sensors.",
    )
    discover_parser.add_argument("--connection", "-c", default=None, help="Saved connection ID or name.")
    _add_tls_and_target_flags(discover_parser)
    discover_parser.add_argument(
        "--auth-mode",
        choices=("bearer", "api_key", "password"),
        default="bearer",
        help="Auth mode for ad-hoc discovery (default: bearer).",
    )
    discover_parser.add_argument("--email", "--username", dest="principal", default=None, help="Operator email or username.")
    discover_parser.add_argument("--password", default=None, help="Operator password for ad-hoc discovery.")
    discover_parser.add_argument("--token", default=None, help="Bearer token or API key for ad-hoc discovery.")
    discover_parser.add_argument("--login-path", default="/auth/login", help="Login endpoint path (default: /auth/login).")
    discover_parser.add_argument("--organization-id", default=None, help="Filter/scope tenants to organization ID.")
    discover_parser.add_argument("--tenant-id", default=None, help="Filter/scope projects to tenant ID.")
    discover_parser.add_argument("--project-id", default=None, help="Discover gateways under project ID.")
    discover_parser.add_argument("--gateway-id", default=None, help="Discover devices under gateway ID.")
    discover_parser.add_argument("--device-id", default=None, help="Discover sensors under device ID.")

    return parser


def _resolve_settings(
    base_settings: Settings | None,
    database_url: str | None,
    timeout: float | None = None,
) -> Settings:
    settings = base_settings or get_settings()
    updates: dict[str, Any] = {}
    if database_url:
        updates["database_url"] = database_url
    if timeout is not None:
        updates["cloud_timeout_seconds"] = timeout
    return settings.model_copy(update=updates) if updates else settings


@asynccontextmanager
async def _service_context(
    settings: Settings,
    *,
    secret_store: SecretStore | None = None,
    http_client_factory: HttpClientFactory | None = None,
):
    engine, session_factory = create_engine_and_sessionmaker(settings.database_url)
    await init_db(engine)
    try:
        async with session_factory() as session:
            yield CloudConnectionService(
                session=session,
                security_manager=SecurityManager(secret_store=secret_store),
                event_bus=EventBus(),
                timeout_seconds=settings.cloud_timeout_seconds,
                http_client_factory=http_client_factory,
            )
    finally:
        await engine.dispose()


async def _resolve_connection_id(service: CloudConnectionService, identifier: str | None) -> str:
    connections = await service.list_connections()
    if identifier:
        for conn in connections:
            if conn.id == identifier:
                return conn.id
        for conn in connections:
            if conn.name == identifier:
                return conn.id
        raise CloudConnectionNotFoundError(f"Cloud connection '{identifier}' not found")

    for conn in connections:
        if conn.is_default:
            return conn.id
    if len(connections) == 1:
        return connections[0].id
    if not connections:
        raise CLIError("No saved cloud connections found. Pass --base-url or run 'create-connection' first.")
    raise CLIError("Multiple cloud connections exist and none is marked default. Specify --connection.")


def _resolve_tls_verify(verify_tls: bool, ca_cert: str | None) -> bool | str:
    if not verify_tls:
        return False
    if ca_cert:
        try:
            return str(SecurityManager.validate_ca_cert_path(ca_cert))
        except FileNotFoundError as exc:
            raise CLIError(str(exc)) from exc
    return True


def _prompt_password_if_needed(principal: str | None, password: str | None, token: str | None) -> str | None:
    if token or password is not None or not principal:
        return password
    if not sys.stdin.isatty():
        raise CLIError("Password is required in non-interactive mode (pass --password or --token).")
    return getpass(f"Password for {principal}: ")


def _build_adhoc_client(
    args: argparse.Namespace,
    settings: Settings,
    http_client_factory: HttpClientFactory | None,
    *,
    access_token: str | None = None,
) -> LocalIoTCloudClient:
    verify = _resolve_tls_verify(not args.no_verify_tls, args.ca_cert)
    timeout = args.timeout if args.timeout is not None else settings.cloud_timeout_seconds
    return LocalIoTCloudClient(
        base_url=args.base_url,
        api_prefix=args.api_prefix,
        verify_tls=verify,
        timeout_seconds=timeout,
        auth_mode=getattr(args, "auth_mode", "bearer"),
        access_token=access_token,
        http_client_factory=http_client_factory or default_http_client_factory,
    )


def _format_connections(items: list[CloudConnectionRead]) -> str:
    if not items:
        return "No saved cloud connections."
    lines: list[str] = []
    for item in items:
        default_tag = " [default]" if item.is_default else ""
        lines.append(
            f"- {item.name}{default_tag} (id={item.id}) | {item.base_url} | state={item.connection_state.value}"
        )
    return "\n".join(lines)


def _format_resource_section(title: str, items: list[CloudResourceItem]) -> list[str]:
    lines = [f"{title} ({len(items)}):"]
    for item in items:
        code_part = f" [{item.code}]" if item.code else ""
        lines.append(f"  - {item.name}{code_part} (id={item.id})")
    return lines


def _format_discovery(result: CloudDiscoveryResult) -> str:
    lines: list[str] = []
    for label, key in (
        ("Organizations", "organizations"),
        ("Tenants", "tenants"),
        ("Projects", "projects"),
        ("Gateways", "gateways"),
        ("Devices", "devices"),
        ("Sensors", "sensors"),
    ):
        items: list[CloudResourceItem] = getattr(result, key)
        if items or key in ("organizations", "tenants", "projects"):
            lines.extend(_format_resource_section(label, items))
    if result.warnings:
        lines.append("Warnings:")
        lines.extend(f"  - {warning}" for warning in result.warnings)
    return "\n".join(lines)


async def _handle_info(settings: Settings) -> tuple[dict[str, Any], str]:
    templates_path = settings.resolve_path(settings.templates_dir)
    templates = load_templates_from_dir(templates_path)
    protocols = create_default_registry().list_protocols()
    payload = {
        "app_name": settings.app_name,
        "version": settings.version,
        "env": settings.env,
        "database_url": settings.database_url,
        "protocol_count": len(protocols),
        "template_count": len(templates),
    }
    text = "\n".join(
        [
            f"{settings.app_name} v{settings.version} ({settings.env})",
            f"Database: {settings.database_url}",
            f"Protocols: {len(protocols)} | Hardware templates: {len(templates)}",
        ]
    )
    return payload, text


async def _handle_adhoc_test(
    args: argparse.Namespace,
    settings: Settings,
    http_client_factory: HttpClientFactory | None,
) -> tuple[dict[str, Any], str]:
    client = _build_adhoc_client(args, settings, http_client_factory)
    started = time.perf_counter()
    try:
        async with client:
            resp = await client.probe_health()
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        reachable = resp.status_code < 500
        state = (
            ConnectionState.AUTH_FAILED
            if resp.status_code in (401, 403)
            else (ConnectionState.CONNECTED if reachable else ConnectionState.ERROR)
        )
        result = CloudTestResult(
            connection_id="adhoc",
            reachable=reachable,
            tls_verified=not args.no_verify_tls,
            authenticated=False,
            status_code=resp.status_code,
            latency_ms=latency_ms,
            connection_state=state,
            detail=f"Probed {client.base_url} (HTTP {resp.status_code})",
        )
    except CloudClientError as exc:
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        result = CloudTestResult(
            connection_id="adhoc",
            reachable=False,
            tls_verified=not args.no_verify_tls,
            authenticated=False,
            status_code=None,
            latency_ms=latency_ms,
            connection_state=ConnectionState.UNREACHABLE,
            detail=str(exc),
        )
    text = f"Reachable: {result.reachable} | TLS verified: {result.tls_verified} | State: {result.connection_state.value} | {result.detail}"
    return result.model_dump(mode="json"), text


async def _handle_adhoc_auth(
    args: argparse.Namespace,
    settings: Settings,
    http_client_factory: HttpClientFactory | None,
) -> tuple[dict[str, Any], str]:
    if args.token:
        client = _build_adhoc_client(args, settings, http_client_factory, access_token=args.token)
        async with client:
            user = await client.get_current_user()
        payload = {"authenticated": True, "user": user}
        return payload, f"Authenticated with token (user={user.get('email') or user.get('username') or 'verified'})"

    password = _prompt_password_if_needed(args.principal, args.password, None)
    if not args.principal or not password:
        raise CLIError("Ad-hoc auth requires --token or --email/--username and --password.")

    client = _build_adhoc_client(args, settings, http_client_factory)
    async with client:
        tokens = await client.login(
            email=args.principal,
            password=password,
            login_path=args.login_path,
        )
    payload = {
        "authenticated": True,
        "username": args.principal,
        "token_type": tokens.token_type,
        "has_refresh_token": bool(tokens.refresh_token),
    }
    return payload, f"Authenticated as {args.principal} (token_type={tokens.token_type})"


async def _handle_adhoc_discover(
    args: argparse.Namespace,
    settings: Settings,
    http_client_factory: HttpClientFactory | None,
) -> tuple[dict[str, Any], str]:
    password = _prompt_password_if_needed(args.principal, args.password, args.token)
    client = _build_adhoc_client(args, settings, http_client_factory, access_token=args.token)
    warnings: list[str] = []

    discovered: dict[str, list[CloudResourceItem]] = {
        "organizations": [],
        "tenants": [],
        "projects": [],
        "gateways": [],
        "devices": [],
        "sensors": [],
    }

    async def _safe_fetch(key: str, coro) -> list[CloudResourceItem]:
        try:
            raw_items = await coro
            return CloudConnectionService._parse_resource_list(raw_items)
        except CloudClientAuthError as exc:
            warnings.append(f"{key}: {exc}")
        except CloudClientError as exc:
            warnings.append(f"{key}: {exc}")
        return []

    async with client:
        if not args.token and args.principal and password:
            await client.login(
                email=args.principal,
                password=password,
                login_path=args.login_path,
            )

        discovered["organizations"] = await _safe_fetch("organizations", client.list_organizations())
        discovered["tenants"] = await _safe_fetch("tenants", client.list_tenants(args.organization_id))
        discovered["projects"] = await _safe_fetch("projects", client.list_projects(args.tenant_id))
        if args.project_id:
            discovered["gateways"] = await _safe_fetch("gateways", client.list_gateways(args.project_id))
        if args.gateway_id:
            discovered["devices"] = await _safe_fetch("devices", client.list_devices(args.gateway_id))
        if args.device_id:
            discovered["sensors"] = await _safe_fetch("sensors", client.list_sensors(args.device_id))

    result = CloudDiscoveryResult(
        connection_id="adhoc",
        organizations=discovered["organizations"],
        tenants=discovered["tenants"],
        projects=discovered["projects"],
        gateways=discovered["gateways"],
        devices=discovered["devices"],
        sensors=discovered["sensors"],
        warnings=warnings,
    )
    return result.model_dump(mode="json"), _format_discovery(result)


async def _dispatch(
    args: argparse.Namespace,
    settings: Settings,
    *,
    secret_store: SecretStore | None = None,
    http_client_factory: HttpClientFactory | None = None,
) -> tuple[Any, str, int]:
    cmd = args.command

    if cmd == "info":
        payload, text = await _handle_info(settings)
        return payload, text, 0

    if cmd == "test" and args.base_url:
        payload, text = await _handle_adhoc_test(args, settings, http_client_factory)
        exit_code = 0 if payload["reachable"] else 1
        return payload, text, exit_code

    if cmd in ("auth", "login") and args.base_url:
        payload, text = await _handle_adhoc_auth(args, settings, http_client_factory)
        return payload, text, 0

    if cmd == "discover" and args.base_url:
        payload, text = await _handle_adhoc_discover(args, settings, http_client_factory)
        return payload, text, 0

    async with _service_context(
        settings,
        secret_store=secret_store,
        http_client_factory=http_client_factory,
    ) as service:
        if cmd in ("list-connections", "connections"):
            items = await service.list_connections()
            return [item.model_dump(mode="json") for item in items], _format_connections(items), 0

        if cmd in ("create-connection", "create"):
            created = await service.create_connection(
                CloudConnectionCreate(
                    name=args.name,
                    base_url=args.base_url,
                    api_prefix=args.api_prefix,
                    mqtt_broker_host=args.mqtt_host,
                    mqtt_broker_port=args.mqtt_port,
                    verify_tls=not args.no_verify_tls,
                    ca_cert_path=args.ca_cert,
                    auth_mode=args.auth_mode,
                    username=args.username,
                    secret=args.secret,
                    organization_id=args.organization_id,
                    tenant_id=args.tenant_id,
                    project_id=args.project_id,
                    is_default=args.default,
                )
            )
            return (
                created.model_dump(mode="json"),
                f"Created connection '{created.name}' (id={created.id})",
                0,
            )

        if cmd in ("delete-connection", "delete"):
            conn_id = await _resolve_connection_id(service, args.connection)
            await service.delete_connection(conn_id)
            return {"deleted": True, "connection_id": conn_id}, f"Deleted connection {conn_id}", 0

        if cmd == "test":
            conn_id = await _resolve_connection_id(service, args.connection)
            result = await service.test_connection(conn_id)
            text = (
                f"Reachable: {result.reachable} | TLS verified: {result.tls_verified} | "
                f"State: {result.connection_state.value} | {result.detail}"
            )
            return result.model_dump(mode="json"), text, (0 if result.reachable else 1)

        if cmd in ("auth", "login"):
            conn_id = await _resolve_connection_id(service, args.connection)
            conn = await service.get_connection(conn_id)
            principal = args.principal or conn.username
            password = _prompt_password_if_needed(principal, args.password, args.token)
            auth_result = await service.authenticate(
                conn_id,
                CloudAuthRequest(
                    email=args.principal,
                    username=principal,
                    password=password,
                    token=args.token,
                    refresh_token=args.refresh_token,
                    login_path=args.login_path,
                ),
            )
            text = (
                f"Authenticated: {auth_result.authenticated} | "
                f"State: {auth_result.connection_state.value} | {auth_result.detail}"
            )
            return auth_result.model_dump(mode="json"), text, (0 if auth_result.authenticated else 1)

        if cmd == "discover":
            conn_id = await _resolve_connection_id(service, args.connection)
            disc_result = await service.discover_resources(
                connection_id=conn_id,
                organization_id=args.organization_id,
                tenant_id=args.tenant_id,
                project_id=args.project_id,
                gateway_id=args.gateway_id,
                device_id=args.device_id,
            )
            return disc_result.model_dump(mode="json"), _format_discovery(disc_result), 0

    raise CLIError(f"Unsupported command: {cmd}")


async def run_cli(
    argv: Sequence[str] | None = None,
    *,
    settings: Settings | None = None,
    secret_store: SecretStore | None = None,
    http_client_factory: HttpClientFactory | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Execute a CLI invocation asynchronously and return an exit code."""
    out = stdout or sys.stdout
    err = stderr or sys.stderr
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    resolved_settings = _resolve_settings(
        settings,
        getattr(args, "database_url", None),
        getattr(args, "timeout", None),
    )
    as_json = bool(getattr(args, "json", False))

    try:
        payload, text, exit_code = await _dispatch(
            args,
            resolved_settings,
            secret_store=secret_store,
            http_client_factory=http_client_factory,
        )
    except (CLIError, CloudConnectionError, CloudClientError, ValidationError) as exc:
        if as_json:
            print(json.dumps({"error": str(exc)}, indent=2), file=err)
        else:
            print(f"Error: {exc}", file=err)
        return 1

    if as_json:
        print(json.dumps(payload, indent=2), file=out)
    else:
        print(text, file=out)
    return exit_code


def main(argv: Sequence[str] | None = None) -> int:
    """Synchronous CLI entrypoint for `python -m app.cli`."""
    return asyncio.run(run_cli(argv))


if __name__ == "__main__":
    raise SystemExit(main())
