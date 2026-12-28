"""Hardware template loader and validation schemas."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field


class TemplateSensorSpec(BaseModel):
    """Sensor specification inside a reusable hardware template."""

    sensor_code: str
    name: str
    unit: str = ""
    generator_mode: str = "sinusoidal"
    generator_config: dict[str, Any] = Field(default_factory=dict)
    sampling_interval_sec: float = 5.0


class TemplateActuatorSpec(BaseModel):
    """Actuator specification inside a reusable hardware template."""

    actuator_code: str
    name: str
    actuator_type: str
    initial_state: dict[str, Any] = Field(default_factory=dict)
    allowed_commands: list[str] = Field(default_factory=list)


class TemplateComponentSpec(BaseModel):
    """Bus/pin hardware component specification."""

    name: str
    component_type: str
    bus_type: str
    bus_address: str | None = None
    pin_config: dict[str, Any] = Field(default_factory=dict)


class HardwareTemplateSpec(BaseModel):
    """Validated reusable virtual hardware template loaded from JSON."""

    code: str
    name: str
    category: str
    description: str = ""
    version: str = "1.0.0"
    default_gateway_type: str = "MQTT"
    default_source_protocol: str = "MQTT"
    components: list[TemplateComponentSpec] = Field(default_factory=list)
    sensors: list[TemplateSensorSpec] = Field(default_factory=list)
    actuators: list[TemplateActuatorSpec] = Field(default_factory=list)


def load_templates_from_dir(templates_dir: Path) -> list[HardwareTemplateSpec]:
    """Load and validate all *.json hardware templates from a directory."""
    if not templates_dir.is_dir():
        return []
    templates: list[HardwareTemplateSpec] = []
    for file_path in sorted(templates_dir.glob("*.json")):
        raw = json.loads(file_path.read_text(encoding="utf-8"))
        templates.append(HardwareTemplateSpec.model_validate(raw))
    return templates
