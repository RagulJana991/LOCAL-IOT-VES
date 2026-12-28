"""Additive migration: quarantine remaining unverified non-Modbus outbox rows on industrial devices."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import uuid

from sqlalchemy import inspect, text
from sqlalchemy.engine import Connection


UNVERIFIED_INDUSTRIAL_EVENT_TYPE = "OUTBOX_UNVERIFIED_INDUSTRIAL_QUARANTINED"


def _build_reason(acquisition_source: str | None, acquisition_protocol: str | None, value: object) -> str:
    src = acquisition_source if acquisition_source is not None else "NULL"
    proto = acquisition_protocol if acquisition_protocol is not None else "NULL"
    if value is None:
        return (
            f"Unverified industrial reading with missing value "
            f"(acquisition_source={src}, acquisition_protocol={proto}); "
            "quarantined from production delivery."
        )
    return (
        f"Unverified non-Modbus reading buffered for industrial Modbus device "
        f"(acquisition_source={src}, acquisition_protocol={proto}); "
        "quarantined from production delivery."
    )


def quarantine_unverified_industrial_rows(sync_conn: Connection) -> int:
    """Idempotently quarantine unverified pending outbox rows for industrial Modbus devices.

    Preserves original event_id, sampled_at, value, unit, sequence, payload_json,
    acquisition_source, acquisition_protocol, and delivery_state for audit history.
    Does NOT affect direct-protocol virtual devices without a Modbus profile.
    """
    existing_tables = set(inspect(sync_conn).get_table_names())
    if not {"telemetry_outbox", "virtual_devices"}.issubset(existing_tables):
        return 0

    existing_cols = {col["name"] for col in inspect(sync_conn).get_columns("telemetry_outbox")}
    required_cols = {"acquisition_source", "acquisition_protocol", "quarantined", "quarantine_reason", "quarantined_at"}
    if not required_cols.issubset(existing_cols):
        return 0

    has_profiles = "industrial_device_profiles" in existing_tables
    if has_profiles:
        device_rows = sync_conn.execute(
            text(
                "SELECT DISTINCT d.id "
                "FROM virtual_devices d "
                "LEFT JOIN industrial_device_profiles p ON p.device_id = d.id "
                "WHERE p.id IS NOT NULL OR d.source_protocol = 'MODBUS'"
            )
        ).fetchall()
    else:
        device_rows = sync_conn.execute(
            text(
                "SELECT DISTINCT id FROM virtual_devices "
                "WHERE source_protocol = 'MODBUS'"
            )
        ).fetchall()

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
    total_quarantined = 0

    for (device_id,) in device_rows:
        candidates = sync_conn.execute(
            text(
                "SELECT id, gateway_id, event_id, sensor_code, value, sampled_at, "
                "       sequence, acquisition_source, acquisition_protocol "
                "FROM telemetry_outbox "
                "WHERE device_id = :device_id "
                "  AND COALESCE(quarantined, 0) = 0 "
                "  AND delivery_state IN ('BUFFERED', 'GENERATED', 'SENT') "
                "  AND ("
                "      acquisition_source IS NULL "
                "      OR acquisition_source != 'MODBUS_TCP' "
                "      OR acquisition_protocol IS NULL "
                "      OR acquisition_protocol != 'MODBUS' "
                "      OR value IS NULL "
                "      OR value != value "
                "      OR value > 1e308 "
                "      OR value < -1e308"
                "  ) "
                "ORDER BY sampled_at ASC, sequence ASC"
            ),
            {"device_id": device_id},
        ).fetchall()

        if not candidates:
            continue

        for row in candidates:
            row_id, _gw_id, _event_id, _sensor_code, value, _sampled_at, _seq, acq_src, acq_proto = row
            reason = _build_reason(acq_src, acq_proto, value)
            sync_conn.execute(
                text(
                    "UPDATE telemetry_outbox "
                    "SET quarantined = 1, "
                    "    quarantine_reason = :reason, "
                    "    quarantined_at = :quarantined_at "
                    "WHERE id = :row_id "
                    "  AND COALESCE(quarantined, 0) = 0"
                ),
                {
                    "reason": reason,
                    "quarantined_at": now_str,
                    "row_id": row_id,
                },
            )

        count = len(candidates)
        total_quarantined += count

        if "runtime_logs" in existing_tables:
            acq_sources = sorted({str(r[7]) if r[7] is not None else "NULL" for r in candidates})
            acq_protocols = sorted({str(r[8]) if r[8] is not None else "NULL" for r in candidates})
            sequences = [r[6] for r in candidates]
            details = json.dumps(
                {
                    "device_id": device_id,
                    "quarantined_count": count,
                    "event_ids": [r[2] for r in candidates],
                    "earliest_sampled_at": str(candidates[0][5]),
                    "latest_sampled_at": str(candidates[-1][5]),
                    "sequence_min": min(sequences),
                    "sequence_max": max(sequences),
                    "acquisition_sources": acq_sources,
                    "acquisition_protocols": acq_protocols,
                    "reason": (
                        "Quarantined unverified non-Modbus pending outbox readings "
                        "for industrial Modbus device while preserving original timestamps, "
                        "event IDs, values, and provenance metadata."
                    ),
                }
            )
            sync_conn.execute(
                text(
                    "INSERT INTO runtime_logs "
                    "(id, level, module, gateway_id, device_id, event_type, message, details_json, created_at) "
                    "VALUES (:id, 'WARNING', 'outbox', :gw_id, :dev_id, :event_type, :msg, :details, :created_at)"
                ),
                {
                    "id": str(uuid.uuid4()),
                    "gw_id": candidates[0][1],
                    "dev_id": device_id,
                    "event_type": UNVERIFIED_INDUSTRIAL_EVENT_TYPE,
                    "msg": (
                        f"Quarantined {count} unverified non-Modbus outbox reading(s) "
                        f"for industrial device {device_id}"
                    ),
                    "details": details,
                    "created_at": now_str,
                },
            )

    return total_quarantined


def apply_phase5a2_quarantine_migration(sync_conn: Connection) -> list[str]:
    """Idempotently quarantine remaining unverified industrial outbox rows."""
    quarantined = quarantine_unverified_industrial_rows(sync_conn)
    if quarantined > 0:
        return [f"quarantined_unverified_industrial_outbox_rows:{quarantined}"]
    return []
