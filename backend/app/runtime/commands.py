"""Validated cloud command processor with deduplication, capability checks, and acks."""

from __future__ import annotations

from datetime import datetime, timezone
import logging
from typing import Any, Awaitable, Callable

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.events import EventBus, SimulatorEvent
from app.core.security import IMPLEMENTED_RUNTIME_COMMANDS, SecurityManager
from app.database.models.base import CommandStatus, utc_now
from app.database.models.edge import VirtualDevice
from app.database.models.operations import CommandHistory, RuntimeLog
from app.protocols.base import BaseProtocolAdapter, CloudCommandEnvelope, CommandAckResult


logger = logging.getLogger(__name__)

CommandExecutor = Callable[[CloudCommandEnvelope], Awaitable[dict[str, Any]]]


class CommandValidationError(Exception):
    """Raised when an inbound command fails identity, expiration, capability, or param checks."""


def validate_command_parameters(command_name: str, params: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize command parameters for the 6 supported runtime commands."""
    name = command_name.strip().upper()
    if name == "START_SIMULATION":
        clear_fault = bool(params.get("clear_fault", False))
        return {"clear_fault": clear_fault}

    if name in ("PAUSE_SIMULATION", "RESTART_SIMULATION"):
        return {}

    if name == "SET_SAMPLING_INTERVAL":
        raw = (
            params.get("sampling_interval_sec")
            if params.get("sampling_interval_sec") is not None
            else params.get("interval_sec")
        )
        if raw is None:
            raw = params.get("interval")
        if raw is None:
            raw = params.get("value")
        if raw is None:
            raise CommandValidationError(
                "SET_SAMPLING_INTERVAL requires 'sampling_interval_sec' (or 'interval_sec')"
            )
        try:
            interval = float(raw)
        except (TypeError, ValueError) as exc:
            raise CommandValidationError("sampling_interval_sec must be numeric") from exc
        if not (1.0 <= interval <= 3600.0):
            raise CommandValidationError("sampling_interval_sec must be between 1 and 3600 seconds")
        return {"sampling_interval_sec": interval}

    if name == "INJECT_FAULT":
        active = bool(params.get("active", True))
        fault_type = str(params.get("fault_type") or "THERMAL_RUNAWAY").strip().upper()
        sensor_code = params.get("sensor_code")
        if sensor_code is not None:
            sensor_code = str(sensor_code).strip().upper()
        override_value = params.get("override_value")
        if override_value is None:
            override_value = params.get("value")
        if override_value is not None:
            try:
                override_value = float(override_value)
            except (TypeError, ValueError) as exc:
                raise CommandValidationError("override_value must be numeric") from exc
        duration_sec = params.get("duration_sec")
        if duration_sec is not None:
            try:
                duration_sec = float(duration_sec)
            except (TypeError, ValueError) as exc:
                raise CommandValidationError("duration_sec must be numeric") from exc
            if duration_sec <= 0:
                raise CommandValidationError("duration_sec must be > 0")
        return {
            "active": active,
            "fault_type": fault_type,
            "sensor_code": sensor_code,
            "override_value": override_value,
            "message": str(params["message"]) if params.get("message") is not None else None,
            "duration_sec": duration_sec,
        }

    if name == "CONFIGURE_SENSOR_PROFILES":
        raw_profiles = params.get("sensor_profiles")
        if raw_profiles is None:
            raw_profiles = params.get("sensors")
        if raw_profiles is None and any(
            k.upper() in ("NOZZLE_TEMP", "BED_TEMP", "POWER", "PRINT_PROGRESS")
            for k in params
        ):
            raw_profiles = params
        if not isinstance(raw_profiles, dict) or not raw_profiles:
            raise CommandValidationError(
                "CONFIGURE_SENSOR_PROFILES requires a non-empty 'sensor_profiles' object"
            )
        normalized: dict[str, dict[str, Any]] = {}
        numeric_fields = {
            "min_value",
            "max_value",
            "target",
            "idle_value",
            "warmup_value",
            "cooling_value",
            "noise",
            "step_rate",
            "cool_rate",
            "calibration_offset",
            "calibration_scale",
        }
        for sensor_code, cfg in raw_profiles.items():
            if not isinstance(cfg, dict):
                raise CommandValidationError(f"Profile for '{sensor_code}' must be an object")
            cleaned: dict[str, Any] = {}
            for k, v in cfg.items():
                if k in numeric_fields and v is not None:
                    try:
                        cleaned[k] = float(v)
                    except (TypeError, ValueError) as exc:
                        raise CommandValidationError(f"'{sensor_code}.{k}' must be numeric") from exc
                elif k == "enabled":
                    cleaned[k] = bool(v)
            if (
                "min_value" in cleaned
                and "max_value" in cleaned
                and cleaned["min_value"] > cleaned["max_value"]
            ):
                raise CommandValidationError(
                    f"'{sensor_code}.min_value' cannot exceed 'max_value'"
                )
            normalized[str(sensor_code).strip().upper()] = cleaned
        return {"sensor_profiles": normalized}

    raise CommandValidationError(f"Command '{name}' is not implemented")


class CommandProcessor:
    """Validates, deduplicates, executes, and acknowledges cloud-to-device commands."""

    def __init__(self, event_bus: EventBus) -> None:
        self._events = event_bus

    @staticmethod
    def _registered_capabilities(device: VirtualDevice) -> set[str]:
        caps = (device.metadata_json or {}).get("capabilities")
        if isinstance(caps, list) and caps:
            return {str(c).strip().upper() for c in caps}
        return set(IMPLEMENTED_RUNTIME_COMMANDS)

    @staticmethod
    async def _send_response_safe(
        adapter: BaseProtocolAdapter | None,
        result: CommandAckResult,
    ) -> None:
        if adapter is None:
            return
        try:
            await adapter.send_command_response(result)
        except Exception as exc:
            logger.warning(
                "Failed to publish command response (%s) for command %s: %s",
                result.status.value,
                result.command_id,
                exc,
            )

    async def process_command(
        self,
        session: AsyncSession,
        device: VirtualDevice,
        envelope: CloudCommandEnvelope,
        *,
        executor: CommandExecutor,
        adapter: BaseProtocolAdapter | None = None,
        now: datetime | None = None,
    ) -> CommandAckResult:
        """Process an inbound command with idempotency, capability checks, and acks."""
        current = now or utc_now()
        target_device_id = device.cloud_device_id or device.id
        cmd_name = envelope.command_name.strip().upper()

        # 1. Deduplication check
        existing = (
            await session.execute(
                select(CommandHistory).where(CommandHistory.command_id == envelope.command_id)
            )
        ).scalar_one_or_none()
        if existing is not None:
            session.add(
                RuntimeLog(
                    level="INFO",
                    module="commands",
                    gateway_id=device.gateway_id,
                    device_id=device.id,
                    event_type="COMMAND_DUPLICATE_IGNORED",
                    message=f"Ignored duplicate command {envelope.command_id} ({cmd_name})",
                    details_json={"command_id": envelope.command_id, "command_name": cmd_name},
                )
            )
            await session.commit()
            return CommandAckResult(
                command_id=envelope.command_id,
                device_id=target_device_id,
                status=CommandStatus.DUPLICATE,
                message=f"Duplicate command {envelope.command_id} already processed as {existing.status.value}",
            )

        # 2. Identity check
        valid_ids = {device.id}
        if device.cloud_device_id:
            valid_ids.add(device.cloud_device_id)
        if not envelope.command_id.strip() or envelope.device_id not in valid_ids:
            err_msg = f"Command device_id '{envelope.device_id}' does not match device '{target_device_id}'"
            history = CommandHistory(
                command_id=envelope.command_id,
                gateway_id=device.gateway_id,
                device_id=device.id,
                command_name=cmd_name,
                payload_json=envelope.parameters,
                status=CommandStatus.FAILED,
                response_json={"status": CommandStatus.FAILED.value, "message": err_msg},
                issued_at=envelope.issued_at,
                expires_at=envelope.expires_at,
                executed_at=current,
                error_message=err_msg,
            )
            session.add(history)
            await session.commit()
            result = CommandAckResult(
                command_id=envelope.command_id,
                device_id=target_device_id,
                status=CommandStatus.FAILED,
                message=err_msg,
            )
            await self._send_response_safe(adapter, result)
            return result

        # 3. Expiration check
        if envelope.expires_at is not None:
            exp = (
                envelope.expires_at
                if envelope.expires_at.tzinfo
                else envelope.expires_at.replace(tzinfo=timezone.utc)
            )
            if exp <= current:
                err_msg = f"Command {envelope.command_id} expired at {exp.isoformat()}"
                history = CommandHistory(
                    command_id=envelope.command_id,
                    gateway_id=device.gateway_id,
                    device_id=device.id,
                    command_name=cmd_name,
                    payload_json=envelope.parameters,
                    status=CommandStatus.EXPIRED,
                    response_json={"status": CommandStatus.FAILED.value, "message": err_msg},
                    issued_at=envelope.issued_at,
                    expires_at=exp,
                    executed_at=current,
                    error_message=err_msg,
                )
                session.add(history)
                session.add(
                    RuntimeLog(
                        level="WARNING",
                        module="commands",
                        gateway_id=device.gateway_id,
                        device_id=device.id,
                        event_type="COMMAND_EXPIRED",
                        message=err_msg,
                        details_json={"command_id": envelope.command_id, "command_name": cmd_name},
                    )
                )
                await session.commit()
                result = CommandAckResult(
                    command_id=envelope.command_id,
                    device_id=target_device_id,
                    status=CommandStatus.FAILED,
                    message=err_msg,
                    details={"reason": "EXPIRED"},
                )
                await self._send_response_safe(adapter, result)
                return result

        # 4. Capability + allowlist + parameter validation
        registered_caps = self._registered_capabilities(device)
        try:
            if cmd_name not in IMPLEMENTED_RUNTIME_COMMANDS or not SecurityManager.is_command_allowed(cmd_name):
                raise CommandValidationError(f"Command '{cmd_name}' is not supported or implemented")
            if cmd_name not in registered_caps:
                raise CommandValidationError(
                    f"Command '{cmd_name}' is not registered in device capabilities"
                )
            normalized_params = validate_command_parameters(cmd_name, envelope.parameters)
        except CommandValidationError as exc:
            err_msg = str(exc)
            history = CommandHistory(
                command_id=envelope.command_id,
                gateway_id=device.gateway_id,
                device_id=device.id,
                command_name=cmd_name,
                payload_json=envelope.parameters,
                status=CommandStatus.FAILED,
                response_json={"status": CommandStatus.FAILED.value, "message": err_msg},
                issued_at=envelope.issued_at,
                expires_at=envelope.expires_at,
                executed_at=current,
                error_message=err_msg,
            )
            session.add(history)
            await session.commit()
            result = CommandAckResult(
                command_id=envelope.command_id,
                device_id=target_device_id,
                status=CommandStatus.FAILED,
                message=err_msg,
            )
            await self._send_response_safe(adapter, result)
            return result

        # 5. Acknowledge accepted command
        history = CommandHistory(
            command_id=envelope.command_id,
            gateway_id=device.gateway_id,
            device_id=device.id,
            command_name=cmd_name,
            payload_json=normalized_params,
            status=CommandStatus.ACKNOWLEDGED,
            response_json={"status": CommandStatus.ACKNOWLEDGED.value},
            issued_at=envelope.issued_at,
            expires_at=envelope.expires_at,
        )
        session.add(history)
        await session.commit()

        ack_result = CommandAckResult(
            command_id=envelope.command_id,
            device_id=target_device_id,
            status=CommandStatus.ACKNOWLEDGED,
            message=f"Accepted {cmd_name}",
        )
        await self._send_response_safe(adapter, ack_result)

        # 6. Execute locally and emit EXECUTED / FAILED
        normalized_envelope = CloudCommandEnvelope(
            command_id=envelope.command_id,
            device_id=target_device_id,
            command_name=cmd_name,
            parameters=normalized_params,
            issued_at=envelope.issued_at,
            expires_at=envelope.expires_at,
        )
        try:
            details = await executor(normalized_envelope)
            history.status = CommandStatus.EXECUTED
            history.executed_at = utc_now()
            msg = f"Executed {cmd_name}"
            history.response_json = {
                "status": CommandStatus.EXECUTED.value,
                "message": msg,
                "details": details,
            }
            session.add(
                RuntimeLog(
                    level="INFO",
                    module="commands",
                    gateway_id=device.gateway_id,
                    device_id=device.id,
                    event_type="COMMAND_EXECUTED",
                    message=msg,
                    details_json={"command_id": envelope.command_id, "command_name": cmd_name, **details},
                )
            )
            await session.commit()
            final_result = CommandAckResult(
                command_id=envelope.command_id,
                device_id=target_device_id,
                status=CommandStatus.EXECUTED,
                message=msg,
                details=details,
            )
        except Exception as exc:
            history.status = CommandStatus.FAILED
            history.executed_at = utc_now()
            history.error_message = str(exc)
            history.response_json = {
                "status": CommandStatus.FAILED.value,
                "message": str(exc),
            }
            session.add(
                RuntimeLog(
                    level="ERROR",
                    module="commands",
                    gateway_id=device.gateway_id,
                    device_id=device.id,
                    event_type="COMMAND_FAILED",
                    message=f"Execution of {cmd_name} failed: {exc}",
                    details_json={"command_id": envelope.command_id, "command_name": cmd_name},
                )
            )
            await session.commit()
            final_result = CommandAckResult(
                command_id=envelope.command_id,
                device_id=target_device_id,
                status=CommandStatus.FAILED,
                message=str(exc),
            )

        await self._send_response_safe(adapter, final_result)
        await self._events.publish(
            SimulatorEvent(
                event_type=f"runtime.command.{final_result.status.value.lower()}",
                source="command_processor",
                gateway_id=device.gateway_id,
                device_id=device.id,
                payload={
                    "command_id": envelope.command_id,
                    "command_name": cmd_name,
                    "status": final_result.status.value,
                },
            )
        )
        return final_result
