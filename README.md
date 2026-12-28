# LocalIoTCloud Virtual Edge Simulator (VES)

Standalone modular, multi-protocol, multi-gateway IoT edge simulation platform for developing, testing, and validating **LocalIoTCloud** without physical IoT hardware.

## Current Milestone: Phase 1 — Foundation Architecture (`v0.1.0`)

Implemented in Phase 1:
- Independent repository structure (`backend/`, `frontend/`, `templates/`, `scenarios/`, `certificates/`, `docs/`)
- FastAPI backend skeleton (`backend/app/main.py`) bound to `127.0.0.1:8090` by default
- Core configuration (`pydantic-settings`), OS keyring credential manager, structured JSON/text logging, and async event bus
- SQLite + SQLAlchemy 2.0 ORM database layer covering all 16 core tables with separate provisioning, administrative, and connection lifecycle states
- Base protocol adapter interfaces (`BaseProtocolAdapter`, `UnifiedTelemetryEvent`, `CloudCommandEnvelope`, `ProtocolRegistry`) decoupling southbound acquisition from northbound uplink
- Cloud Connection Manager (`/api/v1/cloud-connections`) with TLS verification, operator authentication, and project discovery
- Reusable hardware template loader (`templates/*.json`) and Phase 1 pytest suite

## Running Locally (Backend)

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8090 --reload
```

## Running Tests

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```
