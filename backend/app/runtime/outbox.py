"""Persistent store-and-forward telemetry outbox with bounded storage."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import math

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models.base import AcquisitionSource, DeliveryState, ProtocolType, utc_now
from app.database.models.edge import SimulationRuntime
from app.database.models.operations import RuntimeLog, TelemetryOutbox
from app.protocols.base import UnifiedTelemetryEvent


def validate_modbus_provenance(row: TelemetryOutbox) -> tuple[bool, str | None]:
    """Validate that a buffered outbox row is a genuine, finite MODBUS_TCP reading."""
    if row.acquisition_source != AcquisitionSource.MODBUS_TCP.value:
        return (
            False,
            f"Unverified acquisition_source '{row.acquisition_source}' "
            f"(expected '{AcquisitionSource.MODBUS_TCP.value}') for industrial Modbus device",
        )
    if row.acquisition_protocol != ProtocolType.MODBUS.value:
        return (
            False,
            f"Unverified acquisition_protocol '{row.acquisition_protocol}' "
            f"(expected '{ProtocolType.MODBUS.value}') for industrial Modbus device",
        )
    if isinstance(row.payload_json, dict):
        payload_source = row.payload_json.get("acquisition_source")
        if payload_source is not None and payload_source != AcquisitionSource.MODBUS_TCP.value:
            return (
                False,
                f"Mismatched payload acquisition_source '{payload_source}' "
                f"(expected '{AcquisitionSource.MODBUS_TCP.value}') for industrial Modbus device",
            )
        payload_proto = row.payload_json.get("acquisition_protocol")
        if payload_proto is not None and payload_proto != ProtocolType.MODBUS.value:
            return (
                False,
                f"Mismatched payload acquisition_protocol '{payload_proto}' "
                f"(expected '{ProtocolType.MODBUS.value}') for industrial Modbus device",
            )
    if row.value is None or not math.isfinite(row.value):
        return (
            False,
            f"Non-finite or missing reading value '{row.value}' for industrial Modbus device",
        )
    return True, None


@dataclass(slots=True)
class OutboxMetrics:
    """Snapshot of pending, dead-letter, and quarantined outbox counts for a device."""

    queue_depth: int
    dead_letter_count: int
    oldest_pending_at: datetime | None
    quarantined_count: int = 0


class TelemetryOutboxStore:
    """Manages SQLite-backed offline buffering, bounded eviction, and ack cleanup."""

    PENDING_STATES = (
        DeliveryState.BUFFERED,
        DeliveryState.GENERATED,
        DeliveryState.SENT,
    )

    async def get_metrics(self, session: AsyncSession, device_id: str) -> OutboxMetrics:
        pending_stmt = select(
            func.count(TelemetryOutbox.id),
            func.min(TelemetryOutbox.sampled_at),
        ).where(
            TelemetryOutbox.device_id == device_id,
            TelemetryOutbox.dead_letter.is_(False),
            TelemetryOutbox.quarantined.is_(False),
            TelemetryOutbox.delivery_state.in_(self.PENDING_STATES),
        )
        pending_count, oldest = (await session.execute(pending_stmt)).one()

        dl_stmt = select(func.count(TelemetryOutbox.id)).where(
            TelemetryOutbox.device_id == device_id,
            TelemetryOutbox.dead_letter.is_(True),
            TelemetryOutbox.quarantined.is_(False),
        )
        dead_letter_count = (await session.execute(dl_stmt)).scalar_one()

        q_stmt = select(func.count(TelemetryOutbox.id)).where(
            TelemetryOutbox.device_id == device_id,
            TelemetryOutbox.quarantined.is_(True),
        )
        quarantined_count = (await session.execute(q_stmt)).scalar_one()

        return OutboxMetrics(
            queue_depth=int(pending_count or 0),
            dead_letter_count=int(dead_letter_count or 0),
            oldest_pending_at=oldest,
            quarantined_count=int(quarantined_count or 0),
        )

    async def enqueue(
        self,
        session: AsyncSession,
        runtime: SimulationRuntime,
        event: UnifiedTelemetryEvent,
        *,
        sensor_id: str | None = None,
        max_retries: int = 50,
        last_error: str | None = None,
    ) -> TelemetryOutbox:
        """Buffer a telemetry reading while preserving its original sampled_at timestamp."""
        max_size = max(1, int(runtime.outbox_max_size or 1000))
        metrics = await self.get_metrics(session, event.device_id)

        if metrics.queue_depth >= max_size:
            overflow = (metrics.queue_depth - max_size) + 1
            evict_stmt = (
                select(TelemetryOutbox)
                .where(
                    TelemetryOutbox.device_id == event.device_id,
                    TelemetryOutbox.dead_letter.is_(False),
                    TelemetryOutbox.quarantined.is_(False),
                    TelemetryOutbox.delivery_state.in_(self.PENDING_STATES),
                )
                .order_by(TelemetryOutbox.sampled_at.asc(), TelemetryOutbox.sequence.asc())
                .limit(overflow)
            )
            evict_rows = list((await session.execute(evict_stmt)).scalars().all())
            for stale in evict_rows:
                await session.delete(stale)
                runtime.dropped_count += 1
            if evict_rows:
                session.add(
                    RuntimeLog(
                        level="WARNING",
                        module="outbox",
                        gateway_id=event.gateway_id,
                        device_id=event.device_id,
                        event_type="OUTBOX_OVERFLOW_EVICTED",
                        message=f"Evicted {len(evict_rows)} oldest buffered message(s) at outbox limit {max_size}",
                        details_json={"evicted": len(evict_rows), "outbox_max_size": max_size},
                    )
                )

        sampled_at = (
            event.timestamp
            if event.timestamp.tzinfo
            else event.timestamp.replace(tzinfo=timezone.utc)
        )
        row = TelemetryOutbox(
            event_id=event.event_id,
            gateway_id=event.gateway_id,
            device_id=event.device_id,
            sensor_id=sensor_id,
            sensor_code=event.sensor_code,
            value=event.value,
            unit=event.unit,
            sampled_at=sampled_at,
            quality=event.quality,
            source_protocol=event.source_protocol,
            acquisition_source=event.acquisition_source.value,
            acquisition_protocol=event.acquisition_protocol,
            sequence=event.sequence,
            payload_json=event.to_cloud_payload(),
            delivery_state=DeliveryState.BUFFERED,
            retry_count=0,
            max_retries=max_retries,
            last_error=last_error,
        )
        session.add(row)
        await session.flush()
        return row

    async def pending_batch(
        self,
        session: AsyncSession,
        device_id: str,
        *,
        limit: int = 50,
        now: datetime | None = None,
    ) -> list[TelemetryOutbox]:
        """Return oldest due buffered messages for at-least-once retry delivery (excluding quarantined)."""
        current = now or utc_now()
        stmt = (
            select(TelemetryOutbox)
            .where(
                TelemetryOutbox.device_id == device_id,
                TelemetryOutbox.dead_letter.is_(False),
                TelemetryOutbox.quarantined.is_(False),
                TelemetryOutbox.delivery_state.in_(self.PENDING_STATES),
                (TelemetryOutbox.next_retry_at.is_(None) | (TelemetryOutbox.next_retry_at <= current)),
            )
            .order_by(TelemetryOutbox.sampled_at.asc(), TelemetryOutbox.sequence.asc())
            .limit(limit)
        )
        return list((await session.execute(stmt)).scalars().all())

    async def list_pending(
        self,
        session: AsyncSession,
        device_id: str,
        *,
        limit: int = 100,
    ) -> list[TelemetryOutbox]:
        """Return buffered/failed outbox entries for diagnostic inspection."""
        stmt = (
            select(TelemetryOutbox)
            .where(TelemetryOutbox.device_id == device_id)
            .order_by(TelemetryOutbox.sampled_at.desc(), TelemetryOutbox.sequence.desc())
            .limit(limit)
        )
        return list((await session.execute(stmt)).scalars().all())

    async def mark_delivered(
        self,
        session: AsyncSession,
        row: TelemetryOutbox,
        runtime: SimulationRuntime,
    ) -> None:
        """Delete a buffered message only after delivery acknowledgement is received."""
        await session.delete(row)
        runtime.published_count += 1
        await session.flush()

    async def mark_retry_failed(
        self,
        row: TelemetryOutbox,
        runtime: SimulationRuntime,
        error: str,
        *,
        backoff_sec: float = 2.0,
        count_retry: bool = True,
    ) -> None:
        """Record delivery failure while keeping the buffered message for retry."""
        runtime.failed_count += 1
        row.last_error = error
        if count_retry:
            row.retry_count += 1
            delay = min(60.0, backoff_sec * (2 ** max(0, row.retry_count - 1)))
            row.next_retry_at = utc_now() + timedelta(seconds=delay)
            if row.retry_count >= row.max_retries:
                row.dead_letter = True
                row.delivery_state = DeliveryState.FAILED

    async def quarantine_row(
        self,
        session: AsyncSession,
        row: TelemetryOutbox,
        reason: str,
        *,
        event_type: str = "OUTBOX_PROVENANCE_QUARANTINED",
    ) -> bool:
        """Idempotently quarantine an outbox row while preserving its original data and audit history."""
        if row.quarantined:
            return False
        now = utc_now()
        row.quarantined = True
        row.quarantine_reason = reason
        row.quarantined_at = now
        sampled_iso = (
            row.sampled_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
            if row.sampled_at and row.sampled_at.tzinfo
            else (f"{row.sampled_at.isoformat()}Z" if row.sampled_at else None)
        )
        session.add(
            RuntimeLog(
                level="WARNING",
                module="outbox",
                gateway_id=row.gateway_id,
                device_id=row.device_id,
                event_type=event_type,
                message=f"Quarantined outbox reading {row.event_id} ({row.sensor_code}): {reason}",
                details_json={
                    "event_id": row.event_id,
                    "sensor_code": row.sensor_code,
                    "value": row.value,
                    "sampled_at": sampled_iso,
                    "sequence": row.sequence,
                    "acquisition_source": row.acquisition_source,
                    "acquisition_protocol": row.acquisition_protocol,
                    "reason": reason,
                },
            )
        )
        await session.flush()
        return True

    async def mark_permanent_failure(
        self,
        session: AsyncSession,
        row: TelemetryOutbox,
        runtime: SimulationRuntime,
        error: str,
    ) -> None:
        """Move a permanently rejected message (e.g. HTTP 422 / auth error) to dead-letter."""
        runtime.failed_count += 1
        row.last_error = error
        row.dead_letter = True
        row.delivery_state = DeliveryState.FAILED
        session.add(
            RuntimeLog(
                level="ERROR",
                module="outbox",
                gateway_id=row.gateway_id,
                device_id=row.device_id,
                event_type="TELEMETRY_REJECTED_PERMANENT",
                message=error,
                details_json={"event_id": row.event_id, "sensor_code": row.sensor_code},
            )
        )
        await session.flush()
