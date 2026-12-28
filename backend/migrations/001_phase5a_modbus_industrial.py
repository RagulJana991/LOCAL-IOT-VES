"""Additive Phase 5A database migration for industrial profiles and Modbus register mappings."""

from __future__ import annotations

from sqlalchemy import inspect
from sqlalchemy.engine import Connection


def apply_phase5a_migration(sync_conn: Connection) -> list[str]:
    """Idempotently create Phase 5A tables without modifying or dropping existing tables."""
    from app.database.models.edge import IndustrialDeviceProfile, ModbusRegisterMapping

    existing = set(inspect(sync_conn).get_table_names())
    created: list[str] = []

    for model in (IndustrialDeviceProfile, ModbusRegisterMapping):
        table_name = model.__tablename__
        if table_name not in existing:
            model.__table__.create(bind=sync_conn, checkfirst=True)
            created.append(table_name)
    return created
