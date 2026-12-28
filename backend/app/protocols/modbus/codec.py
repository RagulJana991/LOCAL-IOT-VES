"""Modbus register mapping specifications, binary encoding/decoding, and scaling."""

from __future__ import annotations

import struct
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator


SupportedDataType = Literal["int16", "uint16", "int32", "uint32", "float32"]
OrderType = Literal["big", "little"]


class ModbusRegisterSpec(BaseModel):
    """Validated read-only Modbus FC03/FC04 register mapping for a virtual sensor."""

    sensor_code: str = Field(..., min_length=1, max_length=64)
    function_code: int = Field(default=3, ge=3, le=4)
    register_address: int = Field(..., ge=0, le=65535)
    register_count: int = Field(default=1, ge=1, le=2)
    data_type: SupportedDataType = "int16"
    byte_order: OrderType = "big"
    word_order: OrderType = "big"
    scale: float = 0.1
    offset: float = 0.0
    unit: str = ""
    is_enabled: bool = True

    @model_validator(mode="after")
    def _validate_width_and_scale(self) -> "ModbusRegisterSpec":
        if self.scale == 0:
            raise ValueError("Modbus register scale must be non-zero")
        expected_count = 2 if self.data_type in ("int32", "uint32", "float32") else 1
        if self.register_count != expected_count:
            self.register_count = expected_count
        return self


DEFAULT_PRINTER_MODBUS_REGISTERS: list[ModbusRegisterSpec] = [
    ModbusRegisterSpec(
        sensor_code="NOZZLE_TEMP",
        function_code=3,
        register_address=0,
        register_count=1,
        data_type="int16",
        scale=0.1,
        offset=0.0,
        unit="°C",
    ),
    ModbusRegisterSpec(
        sensor_code="BED_TEMP",
        function_code=3,
        register_address=1,
        register_count=1,
        data_type="int16",
        scale=0.1,
        offset=0.0,
        unit="°C",
    ),
    ModbusRegisterSpec(
        sensor_code="POWER",
        function_code=4,
        register_address=2,
        register_count=1,
        data_type="uint16",
        scale=0.1,
        offset=0.0,
        unit="W",
    ),
    ModbusRegisterSpec(
        sensor_code="PRINT_PROGRESS",
        function_code=4,
        register_address=3,
        register_count=1,
        data_type="uint16",
        scale=0.1,
        offset=0.0,
        unit="%",
    ),
]


def _pack_word(word: int, byte_order: OrderType) -> bytes:
    fmt = ">H" if byte_order == "big" else "<H"
    return struct.pack(fmt, word & 0xFFFF)


def _unpack_word(raw_bytes: bytes, byte_order: OrderType) -> int:
    fmt = ">H" if byte_order == "big" else "<H"
    return struct.unpack(fmt, raw_bytes)[0]


def encode_register_value(value: float, spec: ModbusRegisterSpec) -> list[int]:
    """Encode an engineering value into 1 or 2 16-bit Modbus registers."""
    raw = (float(value) - spec.offset) / spec.scale
    if spec.data_type == "int16":
        ival = max(-32768, min(32767, int(round(raw))))
        packed = struct.pack(">h" if spec.byte_order == "big" else "<h", ival)
        return [_unpack_word(packed, spec.byte_order)]

    if spec.data_type == "uint16":
        uval = max(0, min(65535, int(round(raw))))
        packed = struct.pack(">H" if spec.byte_order == "big" else "<H", uval)
        return [_unpack_word(packed, spec.byte_order)]

    endian_prefix = ">" if spec.byte_order == "big" else "<"
    if spec.data_type == "int32":
        ival32 = max(-2147483648, min(2147483647, int(round(raw))))
        raw_bytes = struct.pack(f"{endian_prefix}i", ival32)
    elif spec.data_type == "uint32":
        uval32 = max(0, min(4294967295, int(round(raw))))
        raw_bytes = struct.pack(f"{endian_prefix}I", uval32)
    elif spec.data_type == "float32":
        raw_bytes = struct.pack(f"{endian_prefix}f", float(raw))
    else:
        raise ValueError(f"Unsupported Modbus data_type '{spec.data_type}'")

    w0 = _unpack_word(raw_bytes[0:2], spec.byte_order)
    w1 = _unpack_word(raw_bytes[2:4], spec.byte_order)
    return [w0, w1] if spec.word_order == "big" else [w1, w0]


def decode_register_value(registers: list[int], spec: ModbusRegisterSpec) -> float:
    """Decode 1 or 2 16-bit Modbus registers into a scaled engineering float."""
    if len(registers) < spec.register_count:
        raise ValueError(
            f"Expected {spec.register_count} register(s) for {spec.sensor_code}, got {len(registers)}"
        )

    if spec.data_type in ("int16", "uint16"):
        word_bytes = _pack_word(registers[0], spec.byte_order)
        fmt = (">h" if spec.byte_order == "big" else "<h") if spec.data_type == "int16" else (
            ">H" if spec.byte_order == "big" else "<H"
        )
        raw_num = struct.unpack(fmt, word_bytes)[0]
    else:
        w_a, w_b = registers[0], registers[1]
        ordered = (w_a, w_b) if spec.word_order == "big" else (w_b, w_a)
        raw_bytes = _pack_word(ordered[0], spec.byte_order) + _pack_word(ordered[1], spec.byte_order)
        prefix = ">" if spec.byte_order == "big" else "<"
        if spec.data_type == "int32":
            raw_num = struct.unpack(f"{prefix}i", raw_bytes)[0]
        elif spec.data_type == "uint32":
            raw_num = struct.unpack(f"{prefix}I", raw_bytes)[0]
        elif spec.data_type == "float32":
            raw_num = struct.unpack(f"{prefix}f", raw_bytes)[0]
        else:
            raise ValueError(f"Unsupported Modbus data_type '{spec.data_type}'")

    return round((float(raw_num) * spec.scale) + spec.offset, 4)


def parse_register_specs(raw_items: list[dict[str, Any]] | None) -> list[ModbusRegisterSpec]:
    """Validate a list of register mapping dicts, falling back to 3D printer defaults."""
    if not raw_items:
        return [spec.model_copy() for spec in DEFAULT_PRINTER_MODBUS_REGISTERS]
    return [ModbusRegisterSpec.model_validate(item) for item in raw_items]
