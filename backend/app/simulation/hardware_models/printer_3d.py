"""Virtual 3D Printer simulation model with operating state machine and fault injection."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from app.database.models.base import OperatingState
from app.simulation.generators.base import (
    SensorProfileConfig,
    approach_value,
    build_step_rng,
    finalize_reading,
)


DEFAULT_PRINTER_DEVICE_ID = "ec27ba29-67a7-410a-b2c5-5357801a048b"

PRINTER_SENSOR_DEFAULTS: dict[str, dict[str, Any]] = {
    "NOZZLE_TEMP": {
        "name": "Nozzle Temperature",
        "unit": "°C",
        "min_value": 15.0,
        "max_value": 300.0,
        "idle_value": 25.0,
        "target": 210.0,
        "noise": 0.8,
        "step_rate": 32.0,
        "cool_rate": 24.0,
    },
    "BED_TEMP": {
        "name": "Bed Temperature",
        "unit": "°C",
        "min_value": 15.0,
        "max_value": 130.0,
        "idle_value": 25.0,
        "target": 60.0,
        "noise": 0.4,
        "step_rate": 8.5,
        "cool_rate": 6.0,
    },
    "POWER": {
        "name": "Power Consumption",
        "unit": "W",
        "min_value": 0.0,
        "max_value": 400.0,
        "idle_value": 12.0,
        "warmup_value": 240.0,
        "target": 135.0,
        "cooling_value": 22.0,
        "noise": 4.5,
        "step_rate": 60.0,
    },
    "PRINT_PROGRESS": {
        "name": "Print Progress",
        "unit": "%",
        "min_value": 0.0,
        "max_value": 100.0,
        "idle_value": 0.0,
        "target": 100.0,
        "noise": 0.0,
        "step_rate": 5.0,
    },
}

PRINTER_3D_TEMPLATE_SPEC: dict[str, Any] = {
    "code": "printer_3d",
    "name": "Virtual 3D Printer",
    "category": "additive_manufacturing",
    "description": "Virtual 3D Printer with nozzle/bed thermal dynamics, power draw, print progress, and fault states",
    "version": "1.0.0",
    "default_sampling_interval_sec": 5.0,
    "operating_states": [s.value for s in OperatingState],
    "capabilities": [
        "START_SIMULATION",
        "PAUSE_SIMULATION",
        "RESTART_SIMULATION",
        "SET_SAMPLING_INTERVAL",
        "INJECT_FAULT",
        "CONFIGURE_SENSOR_PROFILES",
    ],
    "sensors": [
        {
            "sensor_code": code,
            "name": cfg["name"],
            "unit": cfg["unit"],
            "generator_mode": "printer_3d",
            "generator_config": dict(cfg),
            "sampling_interval_sec": 5.0,
        }
        for code, cfg in PRINTER_SENSOR_DEFAULTS.items()
    ],
}


@dataclass
class Printer3DSimulator:
    """Stateful physics-inspired 3D printer telemetry generator."""

    seed: int | None = None
    auto_cycle: bool = True
    idle_hold_ticks: int = 2
    operating_state: OperatingState = OperatingState.IDLE
    step_index: int = 0
    idle_ticks: int = 0
    nozzle_temp: float = 25.0
    bed_temp: float = 25.0
    power: float = 12.0
    print_progress: float = 0.0
    fault_type: str | None = None
    fault_sensor: str | None = None
    fault_override_value: float | None = None
    fault_message: str | None = None
    sensor_profiles: dict[str, dict[str, Any]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        merged: dict[str, dict[str, Any]] = {}
        for code, defaults in PRINTER_SENSOR_DEFAULTS.items():
            custom = dict(self.sensor_profiles.get(code, {}))
            merged[code] = {**defaults, **custom}
        self.sensor_profiles = merged

    def configure_profiles(self, profiles: dict[str, dict[str, Any]]) -> None:
        """Merge updated range/target/noise/rate settings into printer sensor profiles."""
        for code, patch in profiles.items():
            key = code.upper()
            base = dict(self.sensor_profiles.get(key, PRINTER_SENSOR_DEFAULTS.get(key, {})))
            base.update(patch)
            self.sensor_profiles[key] = base

    def begin_job(self) -> None:
        """Transition an idle printer into WARMUP for a fresh print cycle."""
        self.fault_type = None
        self.fault_sensor = None
        self.fault_override_value = None
        self.fault_message = None
        self.idle_ticks = 0
        if self.operating_state in (OperatingState.IDLE, OperatingState.COOLING, OperatingState.FAULT):
            self.print_progress = 0.0
            self.operating_state = OperatingState.WARMUP

    def reset(self) -> None:
        """Reset thermal, progress, and fault state to clean initial WARMUP."""
        self.step_index = 0
        self.idle_ticks = 0
        self.nozzle_temp = float(self.sensor_profiles["NOZZLE_TEMP"].get("idle_value", 25.0))
        self.bed_temp = float(self.sensor_profiles["BED_TEMP"].get("idle_value", 25.0))
        self.power = float(self.sensor_profiles["POWER"].get("idle_value", 12.0))
        self.print_progress = 0.0
        self.fault_type = None
        self.fault_sensor = None
        self.fault_override_value = None
        self.fault_message = None
        self.operating_state = OperatingState.WARMUP

    def inject_fault(
        self,
        *,
        fault_type: str = "THERMAL_RUNAWAY",
        sensor_code: str | None = None,
        override_value: float | None = None,
        message: str | None = None,
        active: bool = True,
    ) -> None:
        """Enter or clear the FAULT operating state."""
        if not active:
            self.fault_type = None
            self.fault_sensor = None
            self.fault_override_value = None
            self.fault_message = None
            if self.operating_state == OperatingState.FAULT:
                self.operating_state = OperatingState.COOLING
            return

        self.fault_type = fault_type.upper()
        self.fault_sensor = sensor_code.upper() if sensor_code else None
        self.fault_override_value = override_value
        self.fault_message = message or f"Injected virtual fault: {self.fault_type}"
        self.operating_state = OperatingState.FAULT

    def _profile(self, code: str) -> dict[str, Any]:
        return self.sensor_profiles[code]

    def step(self) -> dict[str, float]:
        """Advance simulation by one sampling interval and return sensor readings."""
        self.step_index += 1
        nozzle_cfg = self._profile("NOZZLE_TEMP")
        bed_cfg = self._profile("BED_TEMP")
        power_cfg = self._profile("POWER")
        prog_cfg = self._profile("PRINT_PROGRESS")

        nozzle_idle = float(nozzle_cfg.get("idle_value", 25.0))
        nozzle_target = float(nozzle_cfg.get("target", 210.0))
        bed_idle = float(bed_cfg.get("idle_value", 25.0))
        bed_target = float(bed_cfg.get("target", 60.0))
        power_idle = float(power_cfg.get("idle_value", 12.0))
        power_warmup = float(power_cfg.get("warmup_value", 240.0))
        power_print = float(power_cfg.get("target", 135.0))
        power_cool = float(power_cfg.get("cooling_value", 22.0))

        if self.operating_state == OperatingState.IDLE:
            self.nozzle_temp = approach_value(
                self.nozzle_temp, nozzle_idle, float(nozzle_cfg.get("cool_rate", 24.0))
            )
            self.bed_temp = approach_value(
                self.bed_temp, bed_idle, float(bed_cfg.get("cool_rate", 6.0))
            )
            self.power = approach_value(
                self.power, power_idle, float(power_cfg.get("step_rate", 60.0))
            )
            self.idle_ticks += 1
            if self.auto_cycle and self.idle_ticks > self.idle_hold_ticks:
                self.begin_job()

        elif self.operating_state == OperatingState.WARMUP:
            self.nozzle_temp = approach_value(
                self.nozzle_temp, nozzle_target, float(nozzle_cfg.get("step_rate", 32.0))
            )
            self.bed_temp = approach_value(
                self.bed_temp, bed_target, float(bed_cfg.get("step_rate", 8.5))
            )
            self.power = approach_value(
                self.power, power_warmup, float(power_cfg.get("step_rate", 120.0))
            )
            self.print_progress = 0.0
            if self.nozzle_temp >= nozzle_target - 5.0 and self.bed_temp >= bed_target - 2.0:
                self.operating_state = OperatingState.PRINTING

        elif self.operating_state == OperatingState.PRINTING:
            self.nozzle_temp = approach_value(self.nozzle_temp, nozzle_target, 6.0)
            self.bed_temp = approach_value(self.bed_temp, bed_target, 3.0)
            self.power = approach_value(
                self.power, power_print, float(power_cfg.get("step_rate", 60.0))
            )
            prog_step = float(prog_cfg.get("step_rate", 5.0))
            self.print_progress = min(
                float(prog_cfg.get("max_value", 100.0)),
                self.print_progress + prog_step,
            )
            if self.print_progress >= float(prog_cfg.get("max_value", 100.0)):
                self.operating_state = OperatingState.COOLING

        elif self.operating_state == OperatingState.COOLING:
            self.nozzle_temp = approach_value(
                self.nozzle_temp, nozzle_idle, float(nozzle_cfg.get("cool_rate", 24.0))
            )
            self.bed_temp = approach_value(
                self.bed_temp, bed_idle, float(bed_cfg.get("cool_rate", 6.0))
            )
            self.power = approach_value(
                self.power, power_cool, float(power_cfg.get("step_rate", 80.0))
            )
            if self.nozzle_temp <= nozzle_idle + 10.0 and self.bed_temp <= bed_idle + 7.0:
                self.operating_state = OperatingState.IDLE
                self.print_progress = 0.0
                self.idle_ticks = 0

        elif self.operating_state == OperatingState.FAULT:
            ftype = (self.fault_type or "THERMAL_RUNAWAY").upper()
            if ftype in ("THERMAL_RUNAWAY", "OVERHEAT"):
                self.nozzle_temp = approach_value(self.nozzle_temp, 275.0, 22.0)
                self.power = approach_value(self.power, 295.0, 80.0)
            elif ftype in ("HEATER_FAILURE", "SENSOR_DROP"):
                self.nozzle_temp = approach_value(self.nozzle_temp, 18.0, 35.0)
                self.bed_temp = approach_value(self.bed_temp, 20.0, 10.0)
                self.power = approach_value(self.power, 4.0, 90.0)
            elif ftype in ("POWER_SURGE",):
                self.power = approach_value(self.power, 360.0, 120.0)
            elif ftype in ("POWER_LOSS",):
                self.power = 0.0
            else:
                self.power = approach_value(self.power, 5.0, 80.0)

        readings: dict[str, float] = {}
        raw_map = {
            "NOZZLE_TEMP": self.nozzle_temp,
            "BED_TEMP": self.bed_temp,
            "POWER": self.power,
            "PRINT_PROGRESS": self.print_progress,
        }
        for code, base_val in raw_map.items():
            cfg = self._profile(code)
            if not bool(cfg.get("enabled", True)):
                continue
            rng = build_step_rng(self.seed, self.step_index, code)
            effective_val = base_val
            noise = float(cfg.get("noise", 0.0))
            if self.operating_state == OperatingState.PRINTING and code == "PRINT_PROGRESS":
                noise = 0.0
            if self.operating_state == OperatingState.FAULT and self.fault_sensor == code and self.fault_override_value is not None:
                effective_val = float(self.fault_override_value)
                noise = 0.0

            readings[code] = finalize_reading(
                effective_val,
                rng=rng,
                noise=noise,
                min_value=float(cfg.get("min_value", -1e9)),
                max_value=float(cfg.get("max_value", 1e9)),
                calibration_offset=float(cfg.get("calibration_offset", 0.0)),
                calibration_scale=float(cfg.get("calibration_scale", 1.0)),
                decimals=1 if code == "PRINT_PROGRESS" else 2,
            )

        return readings

    def to_state_dict(self) -> dict[str, Any]:
        """Serialize internal state for SQLite persistence across pause/restart."""
        return {
            "operating_state": self.operating_state.value,
            "step_index": self.step_index,
            "idle_ticks": self.idle_ticks,
            "nozzle_temp": round(self.nozzle_temp, 4),
            "bed_temp": round(self.bed_temp, 4),
            "power": round(self.power, 4),
            "print_progress": round(self.print_progress, 4),
            "fault_type": self.fault_type,
            "fault_sensor": self.fault_sensor,
            "fault_override_value": self.fault_override_value,
            "fault_message": self.fault_message,
        }

    @classmethod
    def from_state_dict(
        cls,
        state: dict[str, Any] | None,
        *,
        seed: int | None = None,
        auto_cycle: bool = True,
        sensor_profiles: dict[str, dict[str, Any]] | None = None,
        operating_state: OperatingState | None = None,
    ) -> "Printer3DSimulator":
        """Reconstruct a Printer3DSimulator from persisted database state."""
        data = state or {}
        resolved_state = operating_state
        if resolved_state is None:
            raw_state = data.get("operating_state", OperatingState.IDLE.value)
            try:
                resolved_state = OperatingState(raw_state)
            except ValueError:
                resolved_state = OperatingState.IDLE

        return cls(
            seed=seed,
            auto_cycle=auto_cycle,
            operating_state=resolved_state,
            step_index=int(data.get("step_index", 0)),
            idle_ticks=int(data.get("idle_ticks", 0)),
            nozzle_temp=float(data.get("nozzle_temp", 25.0)),
            bed_temp=float(data.get("bed_temp", 25.0)),
            power=float(data.get("power", 12.0)),
            print_progress=float(data.get("print_progress", 0.0)),
            fault_type=data.get("fault_type"),
            fault_sensor=data.get("fault_sensor"),
            fault_override_value=data.get("fault_override_value"),
            fault_message=data.get("fault_message"),
            sensor_profiles=sensor_profiles or {},
        )
