"""Shared pytest fixtures for LocalIoTCloud Virtual Edge Simulator tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
import pytest_asyncio

from app.core.config import Settings
from app.core.security import InMemorySecretStore
from app.main import create_app


class MockCloudState:
    """Mutable state for simulating LocalIoTCloud API responses in tests."""

    def __init__(self) -> None:
        self.reachable: bool = True
        self.reject_auth: bool = False
        self.expected_token: str = "valid-cloud-token"
        self.last_headers: dict[str, str] = {}
        self.last_verify: bool | str | None = None


def build_mock_http_factory(cloud_state: MockCloudState):
    """Return an http_client_factory backed by httpx.MockTransport."""

    def _handler(request: httpx.Request) -> httpx.Response:
        cloud_state.last_headers = dict(request.headers)
        if not cloud_state.reachable:
            raise httpx.ConnectError("Simulated cloud offline", request=request)

        path = request.url.path
        if path == "/health":
            if cloud_state.reject_auth:
                return httpx.Response(401, json={"detail": "Invalid credentials"})
            return httpx.Response(200, json={"status": "healthy"})

        if path == "/api/v1/auth/login":
            if cloud_state.reject_auth:
                return httpx.Response(401, json={"detail": "Bad username or password"})
            return httpx.Response(200, json={"access_token": cloud_state.expected_token})

        auth_header = request.headers.get("authorization", "")
        if cloud_state.reject_auth or auth_header != f"Bearer {cloud_state.expected_token}":
            return httpx.Response(401, json={"detail": "Unauthorized"})

        if path.endswith("/organizations/"):
            return httpx.Response(
                200,
                json=[{"id": "org-1", "name": "Acme Industrial", "code": "ACME"}],
            )
        if path.endswith("/tenants/"):
            return httpx.Response(
                200,
                json=[{"id": "ten-1", "name": "Factory Floor", "code": "PLANT-A"}],
            )
        if path.endswith("/projects/"):
            return httpx.Response(
                200,
                json=[{"id": "proj-1", "name": "Edge Testbed", "code": "EDGE-01"}],
            )
        return httpx.Response(404, json={"detail": f"Unhandled mock path: {path}"})

    transport = httpx.MockTransport(_handler)

    def _factory(verify: bool | str, timeout: float) -> httpx.AsyncClient:
        cloud_state.last_verify = verify
        return httpx.AsyncClient(transport=transport, timeout=timeout)

    return _factory


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    """Create isolated test settings with a temporary SQLite database."""
    db_file = tmp_path / "ves_test.db"
    templates_dir = Path(__file__).resolve().parents[2] / "templates"
    return Settings(
        env="test",
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        templates_dir=templates_dir,
        log_level="WARNING",
    )


@pytest.fixture()
def secret_store() -> InMemorySecretStore:
    """Provide an isolated in-memory secret store."""
    return InMemorySecretStore()


@pytest.fixture()
def mock_cloud_state() -> MockCloudState:
    """Provide mutable state for the mock LocalIoTCloud server."""
    return MockCloudState()


@pytest_asyncio.fixture()
async def api_client(
    test_settings: Settings,
    secret_store: InMemorySecretStore,
    mock_cloud_state: MockCloudState,
):
    """Yield an AsyncClient wired to the FastAPI app with lifespan initialized."""
    app = create_app(
        settings=test_settings,
        secret_store=secret_store,
        http_client_factory=build_mock_http_factory(mock_cloud_state),
    )
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            yield client, app
