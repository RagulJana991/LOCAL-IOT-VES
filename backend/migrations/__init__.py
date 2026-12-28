"""Database additive migrations runner."""

from __future__ import annotations

import importlib
from sqlalchemy.ext.asyncio import AsyncEngine


async def run_additive_migrations(engine: AsyncEngine) -> list[str]:
    """Apply additive schema migrations idempotently against an existing database."""
    mod_5a = importlib.import_module("migrations.001_phase5a_modbus_industrial")
    mod_5a1 = importlib.import_module("migrations.002_phase5a1_provenance_and_sync")
    mod_5a2 = importlib.import_module("migrations.003_quarantine_unverified_industrial_outbox")
    async with engine.begin() as conn:
        applied = await conn.run_sync(mod_5a.apply_phase5a_migration)
        applied.extend(await conn.run_sync(mod_5a1.apply_phase5a1_migration))
        applied.extend(await conn.run_sync(mod_5a2.apply_phase5a2_quarantine_migration))
        return applied
