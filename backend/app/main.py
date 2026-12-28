"""FastAPI application entry point for LocalIoTCloud Virtual Edge Simulator (VES)."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import text

from app.core.config import Settings, get_settings
from app.core.events import EventBus
from app.core.logging import configure_logging
from app.core.security import SecretStore, SecurityManager
from app.database.session import create_engine_and_sessionmaker, init_db
from app.modules.cloud_connection.router import router as cloud_connection_router
from app.modules.cloud_connection.service import CloudAuthCoordinator, HttpClientFactory
from app.modules.hardware.templates import HardwareTemplateSpec, load_templates_from_dir
from app.modules.runtime.router import router as runtime_router
from app.protocols.coap.adapter import CoapExchangeFn
from app.protocols.http.adapter import HttpAdapterClientFactory
from app.protocols.modbus.client import ModbusClientFactory
from app.protocols.mqtt.adapter import MqttClientFactory
from app.protocols.registry import ProtocolDescriptor, create_default_registry
from app.protocols.southbound import create_southbound_registry
from app.protocols.websocket.adapter import WebSocketConnector
from app.runtime.manager import RuntimeManager


DASHBOARD_HTML_PATH = Path(__file__).resolve().parent / "modules" / "runtime" / "dashboard.html"


class JsonEncodingNormalizationMiddleware:
    """Normalize non-UTF8 (e.g. Windows PowerShell cp1252) JSON bodies to UTF-8."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers") or [])
        content_type = headers.get(b"content-type", b"").decode("latin-1").lower()
        if "application/json" not in content_type:
            await self.app(scope, receive, send)
            return

        chunks: list[bytes] = []
        more_body = True
        while more_body:
            message = await receive()
            if message.get("type") == "http.request":
                chunks.append(message.get("body", b""))
                more_body = bool(message.get("more_body", False))
            else:
                more_body = False

        raw_body = b"".join(chunks)
        normalized_body = raw_body
        if raw_body:
            try:
                raw_body.decode("utf-8")
            except UnicodeDecodeError:
                normalized_body = raw_body.decode("cp1252", errors="replace").encode("utf-8")

        sent = False

        async def _replay_receive() -> dict[str, Any]:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": normalized_body, "more_body": False}
            return {"type": "http.disconnect"}

        await self.app(scope, _replay_receive, send)


def create_app(
    settings: Settings | None = None,
    secret_store: SecretStore | None = None,
    http_client_factory: HttpClientFactory | None = None,
    mqtt_client_factory: MqttClientFactory | None = None,
    adapter_http_client_factory: HttpAdapterClientFactory | None = None,
    ws_connector: WebSocketConnector | None = None,
    coap_exchange_fn: CoapExchangeFn | None = None,
    modbus_client_factory: ModbusClientFactory | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    resolved_settings = settings or get_settings()
    configure_logging(
        level=resolved_settings.log_level,
        log_format=resolved_settings.log_format,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        engine, session_factory = create_engine_and_sessionmaker(
            resolved_settings.database_url,
            echo=resolved_settings.env == "debug",
        )
        await init_db(engine)

        app.state.settings = resolved_settings
        app.state.engine = engine
        app.state.session_factory = session_factory
        app.state.security_manager = SecurityManager(secret_store=secret_store)
        app.state.event_bus = EventBus()
        app.state.protocol_registry = create_default_registry()
        app.state.southbound_registry = create_southbound_registry()
        app.state.cloud_auth_coordinator = CloudAuthCoordinator()
        app.state.http_client_factory = http_client_factory
        app.state.runtime_manager = RuntimeManager(
            session_factory=session_factory,
            security_manager=app.state.security_manager,
            event_bus=app.state.event_bus,
            settings=resolved_settings,
            protocol_registry=app.state.protocol_registry,
            southbound_registry=app.state.southbound_registry,
            mqtt_client_factory=mqtt_client_factory,
            http_client_factory=adapter_http_client_factory,
            ws_connector=ws_connector,
            coap_exchange_fn=coap_exchange_fn,
            modbus_client_factory=modbus_client_factory,
        )
        await app.state.runtime_manager.startup()

        try:
            yield
        finally:
            await app.state.runtime_manager.shutdown()
            await engine.dispose()

    app = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.version,
        description="Modular, multi-protocol, multi-gateway IoT edge simulation platform",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.add_middleware(JsonEncodingNormalizationMiddleware)

    app.include_router(cloud_connection_router)
    app.include_router(runtime_router)

    @app.get("/", include_in_schema=False)
    async def root_redirect() -> RedirectResponse:
        return RedirectResponse(url="/dashboard")

    @app.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
    async def runtime_dashboard() -> HTMLResponse:
        """Serve the lightweight Phase 3 simulator administration dashboard."""
        content = DASHBOARD_HTML_PATH.read_text(encoding="utf-8")
        return HTMLResponse(content=content)

    @app.get("/health", tags=["system"])
    async def health(request: Request) -> dict[str, Any]:
        """Health check verifying backend process and SQLite connectivity."""
        async with request.app.state.session_factory() as session:
            await session.execute(text("SELECT 1"))
        return {
            "status": "ok",
            "app": resolved_settings.app_name,
            "version": resolved_settings.version,
            "database": "ok",
        }

    @app.get("/api/v1/system/info", tags=["system"])
    async def system_info(request: Request) -> dict[str, Any]:
        """Return runtime configuration summary and loaded capabilities."""
        templates_path = resolved_settings.resolve_path(resolved_settings.templates_dir)
        templates = load_templates_from_dir(templates_path)
        protocols = request.app.state.protocol_registry.list_protocols()
        return {
            "app_name": resolved_settings.app_name,
            "version": resolved_settings.version,
            "env": resolved_settings.env,
            "host": resolved_settings.host,
            "port": resolved_settings.port,
            "protocol_count": len(protocols),
            "template_count": len(templates),
        }

    @app.get("/api/v1/protocols", response_model=list[ProtocolDescriptor], tags=["protocols"])
    async def list_protocols(request: Request) -> list[ProtocolDescriptor]:
        """List all supported and planned northbound/southbound protocols."""
        return request.app.state.protocol_registry.list_protocols()

    @app.get("/api/v1/templates", response_model=list[HardwareTemplateSpec], tags=["hardware"])
    async def list_hardware_templates() -> list[HardwareTemplateSpec]:
        """List reusable virtual hardware templates from the templates directory."""
        templates_path = resolved_settings.resolve_path(resolved_settings.templates_dir)
        return load_templates_from_dir(templates_path)

    return app


app = create_app()
