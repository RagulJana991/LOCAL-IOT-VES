"""Security manager, OS keyring secret storage, and command allowlist."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Protocol, runtime_checkable

import keyring
from keyring.errors import PasswordDeleteError


KEYRING_SERVICE_PREFIX = "localiotcloud-ves"

IMPLEMENTED_RUNTIME_COMMANDS: frozenset[str] = frozenset(
    {
        "START_SIMULATION",
        "PAUSE_SIMULATION",
        "RESTART_SIMULATION",
        "SET_SAMPLING_INTERVAL",
        "INJECT_FAULT",
        "CONFIGURE_SENSOR_PROFILES",
    }
)

ALLOWLISTED_COMMANDS: frozenset[str] = frozenset(
    {
        "START_MOTOR",
        "STOP_MOTOR",
        "SET_SPEED",
        "RELAY_ON",
        "RELAY_OFF",
        "SET_INTERVAL",
        "READ_SENSOR",
        "REBOOT",
        "GET_STATUS",
        "RESET_FAULT",
        *IMPLEMENTED_RUNTIME_COMMANDS,
    }
)

SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "api_key",
        "private_key",
        "mqtt_password",
        "authorization",
        "x-api-key",
        "x-device-key",
    }
)


@runtime_checkable
class SecretStore(Protocol):
    """Protocol for secret persistence backends (OS keyring or test store)."""

    def set_secret(self, service: str, username: str, secret: str) -> None: ...

    def get_secret(self, service: str, username: str) -> str | None: ...

    def delete_secret(self, service: str, username: str) -> None: ...


class KeyringSecretStore:
    """OS credential store adapter backed by the `keyring` library."""

    def set_secret(self, service: str, username: str, secret: str) -> None:
        keyring.set_password(service, username, secret)

    def get_secret(self, service: str, username: str) -> str | None:
        return keyring.get_password(service, username)

    def delete_secret(self, service: str, username: str) -> None:
        try:
            keyring.delete_password(service, username)
        except PasswordDeleteError:
            pass


class InMemorySecretStore:
    """Ephemeral in-memory secret store for automated testing."""

    def __init__(self) -> None:
        self._secrets: dict[tuple[str, str], str] = {}

    def set_secret(self, service: str, username: str, secret: str) -> None:
        self._secrets[(service, username)] = secret

    def get_secret(self, service: str, username: str) -> str | None:
        return self._secrets.get((service, username))

    def delete_secret(self, service: str, username: str) -> None:
        self._secrets.pop((service, username), None)


class SecurityManager:
    """Coordinates credential references, TLS validation, and redaction."""

    def __init__(self, secret_store: SecretStore | None = None) -> None:
        self._store: SecretStore = secret_store or KeyringSecretStore()

    @staticmethod
    def build_service_name(entity_type: str, credential_type: str) -> str:
        """Build a scoped keyring service identifier."""
        return f"{KEYRING_SERVICE_PREFIX}:{entity_type}:{credential_type}"

    @staticmethod
    def fingerprint(secret: str) -> str:
        """Return a short non-reversible SHA-256 fingerprint for audit tracking."""
        return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:16]

    def store_secret(
        self,
        entity_type: str,
        entity_id: str,
        credential_type: str,
        secret: str,
    ) -> tuple[str, str, str]:
        """Persist a secret in the configured SecretStore and return (service, username, fingerprint)."""
        service = self.build_service_name(entity_type, credential_type)
        self._store.set_secret(service, entity_id, secret)
        return service, entity_id, self.fingerprint(secret)

    def retrieve_secret(self, service: str, username: str) -> str | None:
        """Fetch a secret from the configured SecretStore."""
        return self._store.get_secret(service, username)

    def remove_secret(self, service: str, username: str) -> None:
        """Delete a secret from the configured SecretStore."""
        self._store.delete_secret(service, username)

    @staticmethod
    def is_command_allowed(command_name: str) -> bool:
        """Validate command names against the simulator allowlist."""
        return command_name.strip().upper() in ALLOWLISTED_COMMANDS

    @staticmethod
    def validate_ca_cert_path(ca_cert_path: str | None) -> Path | None:
        """Verify that a configured CA certificate path exists and is a file."""
        if not ca_cert_path:
            return None
        path = Path(ca_cert_path).expanduser().resolve()
        if not path.is_file():
            raise FileNotFoundError(f"Trusted CA certificate file not found: {path}")
        return path

    @classmethod
    def redact_dict(cls, payload: dict) -> dict:
        """Return a redacted copy of a mapping for safe logging."""
        sanitized: dict = {}
        for key, value in payload.items():
            if key.lower() in SENSITIVE_KEYS:
                sanitized[key] = "***REDACTED***"
            elif isinstance(value, dict):
                sanitized[key] = cls.redact_dict(value)
            elif isinstance(value, list):
                sanitized[key] = [
                    cls.redact_dict(item) if isinstance(item, dict) else item
                    for item in value
                ]
            else:
                sanitized[key] = value
        return sanitized
