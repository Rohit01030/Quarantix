"""Application configuration loaded from environment / .env."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_LOCALHOST_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class Settings(BaseSettings):
    """Typed runtime settings for Quarantix."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Web UI & API
    app_host: str = Field(default="127.0.0.1")
    app_port: int = Field(default=8080, ge=1024, le=65535)
    secret_key: str = Field(default="changeme-generate-a-long-random-secret-key")
    session_ttl_seconds: int = Field(default=28800, ge=300, le=86400)
    session_cookie_secure: bool = Field(default=False)

    # Initial analyst bootstrap
    admin_username: str = Field(default="analyst", min_length=3, max_length=64)
    admin_password: str = Field(default="changeme-use-a-strong-password")

    # Database & storage
    database_url: str = Field(default="sqlite:///./data/quarantix.db")
    data_dir: Path = Field(default=Path("./data"))

    # Upload & archive safety limits
    max_upload_mb: int = Field(default=100, ge=1, le=1024)
    max_apk_entries: int = Field(default=25000, ge=1, le=200000)
    max_apk_uncompressed_mb: int = Field(default=512, ge=1, le=4096)
    max_apk_compression_ratio: int = Field(default=50, ge=1, le=500)

    # MobSF (REST API only)
    mobsf_url: str = Field(default="http://127.0.0.1:8000")
    mobsf_api_key: str = Field(default="changeme")
    mobsf_analyzer_identifier: str = Field(default="127.0.0.1:5554")

    # Sandbox
    sandbox_netns: str = Field(default="quarantix-ns")
    sandbox_timeout_seconds: int = Field(default=300, ge=30, le=3600)
    avd_name: str = Field(default="quarantix")

    # ML & AI
    model_dir: Path = Field(default=Path("./ml/models/artifacts"))
    report_mode: Literal["template", "llm"] = Field(default="template")
    llm_base_url: str = Field(default="http://127.0.0.1:11434")
    llm_model: str = Field(default="llama3.2:3b")

    # Logging
    log_level: str = Field(default="INFO")

    @field_validator("app_host")
    @classmethod
    def _require_localhost(cls, value: str) -> str:
        cleaned = value.strip()
        if cleaned not in _LOCALHOST_HOSTS:
            raise ValueError(
                f"APP_HOST must bind to localhost ({sorted(_LOCALHOST_HOSTS)}), got {cleaned!r}"
            )
        return cleaned

    @property
    def cases_dir(self) -> Path:
        """Directory holding per-case evidence and stage outputs."""
        return self.data_dir / "cases"

    @property
    def max_upload_bytes(self) -> int:
        """Maximum allowed APK upload size in bytes."""
        return self.max_upload_mb * 1024 * 1024

    @property
    def max_apk_uncompressed_bytes(self) -> int:
        """Maximum allowed total uncompressed APK archive size in bytes."""
        return self.max_apk_uncompressed_mb * 1024 * 1024

    def assert_runtime_secrets(self) -> None:
        """Fail closed if default placeholder secrets are still configured."""
        if self.secret_key.startswith("changeme") or len(self.secret_key) < 32:
            raise ValueError(
                "SECRET_KEY must be replaced with a random secret of at least 32 characters"
            )
        if self.admin_password.startswith("changeme") or len(self.admin_password) < 12:
            raise ValueError(
                "ADMIN_PASSWORD must be replaced with a strong password (>= 12 characters)"
            )
