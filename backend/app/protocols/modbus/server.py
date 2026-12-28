"""Virtual Modbus TCP server backed by pymodbus and linked to simulation readings."""

from __future__ import annotations

import logging
from typing import Any

from pymodbus.datastore import ModbusSequentialDataBlock, ModbusServerContext, ModbusSlaveContext
from pymodbus.server import ModbusTcpServer

from app.protocols.modbus.codec import (
    DEFAULT_PRINTER_MODBUS_REGISTERS,
    ModbusRegisterSpec,
    encode_register_value,
)


logger = logging.getLogger(__name__)


class ReadOnlySlaveContext(ModbusSlaveContext):
    """Modbus slave context rejecting external writes so virtual device stays read-only."""

    def setValues(self, fc_as_hex: int, address: int, values: list[int] | list[bool]) -> None:
        logger.warning(
            "Blocked external Modbus write attempt (fc=%s, address=%s); server is read-only",
            fc_as_hex,
            address,
        )

    def set_internal_values(self, fc: int, address: int, values: list[int]) -> None:
        """Internal simulation-engine update hook for HR (FC03) and IR (FC04)."""
        super().setValues(fc, address, values)


class VirtualModbusTcpServer:
    """In-process pymodbus TCP server exposing simulated printer registers on 127.0.0.1:1502."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 1502,
        unit_id: int = 1,
        register_size: int = 32,
        register_specs: list[ModbusRegisterSpec] | None = None,
    ) -> None:
        self.host = host
        self.port = int(port)
        self.unit_id = int(unit_id)
        self.register_specs = register_specs or [s.model_copy() for s in DEFAULT_PRINTER_MODBUS_REGISTERS]

        max_addr = max(
            [register_size - 1]
            + [spec.register_address + spec.register_count for spec in self.register_specs]
        )
        block_size = max(register_size, max_addr + 1)
        self._hr_block = ModbusSequentialDataBlock(1, [0] * block_size)
        self._ir_block = ModbusSequentialDataBlock(1, [0] * block_size)
        self._slave = ReadOnlySlaveContext(
            hr=self._hr_block,
            ir=self._ir_block,
        )
        self._context = ModbusServerContext(slaves={self.unit_id: self._slave}, single=False)
        self._server: ModbusTcpServer | None = None
        self._running: bool = False

    @property
    def is_running(self) -> bool:
        return self._running and self._server is not None

    @property
    def bound_port(self) -> int:
        if self._server is not None and self._server.transport is not None:
            sockets = getattr(self._server.transport, "sockets", None)
            if sockets:
                return int(sockets[0].getsockname()[1])
        return self.port

    async def start(self) -> None:
        """Start the Modbus TCP server in the background on the active asyncio loop."""
        if self._running and self._server is not None:
            return
        self._server = ModbusTcpServer(
            self._context,
            address=(self.host, self.port),
            ignore_missing_slaves=False,
        )
        await self._server.serve_forever(background=True)
        transport = getattr(self._server, "transport", None)
        sockets = getattr(transport, "sockets", None) if transport is not None else None
        if transport is None or not sockets:
            try:
                await self._server.shutdown()
            except Exception:
                pass
            self._server = None
            self._running = False
            raise OSError(f"Failed to bind Modbus TCP server on {self.host}:{self.port}")
        self._running = True
        logger.info("Started VirtualModbusTcpServer on %s:%s (unit_id=%s)", self.host, self.bound_port, self.unit_id)

    async def stop(self) -> None:
        """Stop the Modbus TCP server and close its listening socket."""
        self._running = False
        server = self._server
        self._server = None
        if server is not None:
            try:
                await server.shutdown()
            except Exception:
                logger.exception("Error shutting down VirtualModbusTcpServer")

    def update_from_readings(self, readings: dict[str, float]) -> dict[str, list[int]]:
        """Encode current simulation sensor readings into the Modbus HR/IR register store."""
        written: dict[str, list[int]] = {}
        upper_readings = {k.upper(): v for k, v in readings.items()}
        for spec in self.register_specs:
            if not spec.is_enabled:
                continue
            code = spec.sensor_code.upper()
            if code not in upper_readings:
                continue
            words = encode_register_value(upper_readings[code], spec)
            self._slave.set_internal_values(spec.function_code, spec.register_address, words)
            written[code] = words
        return written

    def get_register_snapshot(self) -> list[dict[str, Any]]:
        """Return current raw register words for diagnostics and dashboard inspection."""
        snapshot: list[dict[str, Any]] = []
        for spec in self.register_specs:
            words = self._slave.getValues(spec.function_code, spec.register_address, spec.register_count)
            snapshot.append(
                {
                    "sensor_code": spec.sensor_code,
                    "function_code": spec.function_code,
                    "register_address": spec.register_address,
                    "register_count": spec.register_count,
                    "data_type": spec.data_type,
                    "raw_registers": list(words),
                }
            )
        return snapshot
