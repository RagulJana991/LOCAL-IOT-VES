"""Application configuration powered by pydantic-settings."""

from pathlib import Path
from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


BACKEND_DIR = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND_DIR.parent


def _read_version() -> str:
    version_file = REPO_ROOT / "VERSION"
    if version_file.is_file():
        return version_file.read_text(encoding="utf-8").strip()
    return "0.1.0"


class Settings(BaseSettings):
    """Runtime settings for the Virtual Edge Simulator backend."""

    model_config = SettingsConfigDict(
        env_prefix="VES_",
        env_file=str(REPO_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "LocalIoTCloud Virtual Edge Simulator"
    version: str = Field(default_factory=_read_version)
    env: str = "development"
    host: str = "127.0.0.1"
    port: int = 8090
    log_level: str = "INFO"
    log_format: str = "text"  # "text" or "json"

    database_url: str = Field(
        default_factory=lambda: f"sqlite+aiosqlite:///{(REPO_ROOT / 'data' / 'ves.db').as_posix()}"
    )

    cloud_verify_tls: bool = True
    cloud_timeout_seconds: float = 10.0

    default_sampling_interval_sec: float = 5.0
    default_heartbeat_interval_sec: float = 30.0
    outbox_max_size: int = 1000
    mqtt_reconnect_min_delay_sec: float = 1.0
    mqtt_reconnect_max_delay_sec: float = 60.0
    auto_resume_runtimes: bool = True

    default_modbus_host: str = "127.0.0.1"
    default_modbus_port: int = 1502
    default_modbus_timeout_sec: float = 3.0

    cors_origins: list[str] = Field(
        default_factory=lambda: [
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "http://127.0.0.1:8090",
            "http://localhost:8090",
        ]
    )

    templates_dir: Path = Field(default=REPO_ROOT / "templates")
    scenarios_dir: Path = Field(default=REPO_ROOT / "scenarios")
    certificates_dir: Path = Field(default=REPO_ROOT / "certificates")

    def resolve_path(self, path: Path) -> Path:
        """Resolve relative paths against the repository root."""
        if path.is_absolute():
            return path
        return (REPO_ROOT / path).resolve()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
