"""Pluggable northbound and southbound protocol adapter interfaces and registry."""

from app.protocols.base import (
    AdapterHealth,
    AdapterStatus,
    BaseProtocolAdapter,
    CloudCommandEnvelope,
    CommandAckResult,
    CommandCallback,
    ProtocolCapability,
    PublishResult,
    UnifiedTelemetryEvent,
)
from app.protocols.registry import ProtocolDescriptor, ProtocolRegistry, create_default_registry

__all__ = [
    "AdapterHealth",
    "AdapterStatus",
    "BaseProtocolAdapter",
    "CloudCommandEnvelope",
    "CommandAckResult",
    "CommandCallback",
    "ProtocolCapability",
    "ProtocolDescriptor",
    "ProtocolRegistry",
    "PublishResult",
    "UnifiedTelemetryEvent",
    "create_default_registry",
]
