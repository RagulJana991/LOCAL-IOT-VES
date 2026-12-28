"""Reusable deterministic sensor value generators and profile helpers."""

from __future__ import annotations

import math
import random
from typing import Any

from pydantic import BaseModel, Field


class SensorProfileConfig(BaseModel):
    """Configurable operating range, noise, and calibration for a virtual sensor."""

    min_value: float = 0.0
    max_value: float = 100.0
    target: float | None = None
    idle_value: float | None = None
    noise: float = 0.5
    step_rate: float | None = None
    base: float = 0.0
    amplitude: float = 10.0
    cycles: float = 1.0
    enabled: bool = True
    calibration_offset: float = 0.0
    calibration_scale: float = 1.0


def build_step_rng(seed: int | None, step_index: int, salt: str = "") -> random.Random:
    """Create a deterministic RNG for a simulation step when seeded, else system RNG."""
    if seed is None:
        return random.Random()
    return random.Random(f"{seed}:{step_index}:{salt}")


def approach_value(current: float, target: float, max_step: float) -> float:
    """Move `current` smoothly toward `target` by at most `max_step`."""
    delta = target - current
    if abs(delta) <= max_step:
        return target
    return current + math.copysign(max_step, delta)


def finalize_reading(
    raw_value: float,
    *,
    rng: random.Random,
    noise: float = 0.0,
    min_value: float | None = None,
    max_value: float | None = None,
    calibration_offset: float = 0.0,
    calibration_scale: float = 1.0,
    decimals: int = 2,
) -> float:
    """Apply Gaussian-like bounded noise, clamping, calibration, and rounding."""
    noisy = raw_value + (rng.uniform(-noise, noise) if noise > 0 else 0.0)
    if min_value is not None:
        noisy = max(min_value, noisy)
    if max_value is not None:
        noisy = min(max_value, noisy)
    calibrated = (noisy * calibration_scale) + calibration_offset
    return round(calibrated, decimals)


class GenericWaveformGenerator:
    """Fallback deterministic generator for generic sinusoidal/random-walk templates."""

    @staticmethod
    def sample(
        sensor_code: str,
        mode: str,
        config: dict[str, Any],
        *,
        step_index: int,
        seed: int | None,
        previous_value: float | None,
        calibration_offset: float = 0.0,
        calibration_scale: float = 1.0,
    ) -> float:
        rng = build_step_rng(seed, step_index, sensor_code)
        base = float(config.get("base", 25.0))
        amplitude = float(config.get("amplitude", 5.0))
        noise = float(config.get("noise", 0.5))
        cycles = float(config.get("cycles", 1.0))
        min_val = config.get("min_value")
        max_val = config.get("max_value")

        if mode == "constant":
            raw = base
        elif mode == "random_walk":
            start = previous_value if previous_value is not None else base
            step = float(config.get("step_rate", 1.0))
            raw = start + rng.uniform(-step, step)
        else:
            angle = (step_index / 12.0) * math.pi * cycles
            raw = base + amplitude * math.sin(angle)

        return finalize_reading(
            raw,
            rng=rng,
            noise=noise,
            min_value=float(min_val) if min_val is not None else None,
            max_value=float(max_val) if max_val is not None else None,
            calibration_offset=calibration_offset,
            calibration_scale=calibration_scale,
        )
