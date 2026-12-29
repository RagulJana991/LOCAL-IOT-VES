"""Run a disposable VES printer demo. Use Poll Now in the local dashboard."""

from contextlib import asynccontextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx
import uvicorn
from fastapi import FastAPI

from app.core.config import Settings
from app.core.security import InMemorySecretStore
from app.main import create_app


def create_demo(database: Path) -> FastAPI:
    settings = Settings(
        database_url=f"sqlite+aiosqlite:///{database.resolve().as_posix()}",
        host="127.0.0.1",
        port=8090,
        auto_resume_runtimes=False,
    )
    app = create_app(settings=settings, secret_store=InMemorySecretStore())
    original_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(application: FastAPI):
        async with original_lifespan(application):
            # Use the same registration route as the dashboard's API clients.
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=application), base_url="http://demo"
            ) as client:
                response = await client.post(
                    "/api/v1/runtime/devices",
                    json={
                        "name": "Lab printer",
                        "code": "VES-LAB-01",
                        "seed": 42,
                        "southbound_protocol": "MODBUS",
                        "modbus_host": "127.0.0.1",
                        "modbus_port": 1502,
                        "modbus_server_enabled": True,
                    },
                )
                response.raise_for_status()
            yield

    app.router.lifespan_context = lifespan
    return app


if __name__ == "__main__":
    with TemporaryDirectory(prefix="ves-demo-") as directory:
        demo = create_demo(Path(directory) / "printer.db")
        print("Open http://127.0.0.1:8090/dashboard and choose Poll Now in section 5.")
        uvicorn.run(demo, host="127.0.0.1", port=8090)
