"""Application configuration loaded from environment variables and .env files."""

from __future__ import annotations

import json
import logging
import os
import stat
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = BACKEND_DIR.parent

logger = logging.getLogger("sophos_manager.config")


def parse_cors_origins(value: str | list[str] | None) -> list[str]:
    """Parse CORS origins from a comma-separated string, JSON array, or list."""
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]

    raw = value.strip()
    if not raw:
        return []
    if raw.startswith("["):
        try:
            parsed: Any = json.loads(raw)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, list):
            return [str(item).strip() for item in parsed if str(item).strip()]

    return [origin.strip() for origin in raw.split(",") if origin.strip()]


class Settings(BaseSettings):
    """Runtime settings for Sophos Web Manager backend."""

    model_config = SettingsConfigDict(
        env_file=(PROJECT_ROOT / ".env", BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    DATABASE_URL: str = "mysql+asyncmy://sophos_app@127.0.0.1:3306/sophos_manager"
    VAULT_MASTER_KEY: str = ""
    VAULT_MASTER_KEY_FILE: str = ""
    JWT_SECRET_KEY: str = ""
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 480
    ADMIN_USERNAME: str = "admin"
    ADMIN_PASSWORD: str = ""
    CORS_ORIGINS: str | list[str] = "http://localhost:3000"
    LOG_LEVEL: str = "INFO"
    MAX_CONCURRENT_FIREWALLS: int = 4
    SOPHOS_REQUEST_TIMEOUT: float = 15.0

    @field_validator("MAX_CONCURRENT_FIREWALLS")
    @classmethod
    def validate_concurrency(cls, value: int) -> int:
        """Ensure concurrency limit stays positive."""
        return max(1, value)

    @field_validator("SOPHOS_REQUEST_TIMEOUT")
    @classmethod
    def validate_timeout(cls, value: float) -> float:
        """Ensure HTTP request timeout stays positive."""
        return max(1.0, value)

    @field_validator("LOG_LEVEL")
    @classmethod
    def validate_log_level(cls, value: str) -> str:
        """Normalize log level string."""
        normalized = (value or "INFO").strip().upper()
        return normalized or "INFO"

    @property
    def cors_origins_list(self) -> list[str]:
        """Return normalized list of allowed CORS origins."""
        return parse_cors_origins(self.CORS_ORIGINS)

    def resolve_vault_master_key(self) -> str:
        """Resolve Fernet master key from VAULT_MASTER_KEY or external chmod-600 key file."""
        inline_key = (self.VAULT_MASTER_KEY or "").strip()
        if inline_key:
            return inline_key

        key_file_raw = (self.VAULT_MASTER_KEY_FILE or "").strip()
        if not key_file_raw:
            return ""

        key_path = Path(key_file_raw)
        if not key_path.is_absolute():
            key_path = PROJECT_ROOT / key_path

        if not key_path.is_file():
            raise FileNotFoundError(
                f"Configured VAULT_MASTER_KEY_FILE does not exist: {key_path}"
            )

        if os.name == "posix":
            file_mode = stat.S_IMODE(key_path.stat().st_mode)
            if file_mode & 0o077:
                logger.warning(
                    "VAULT_MASTER_KEY_FILE %s has permissive mode %o; expected 0600.",
                    key_path,
                    file_mode,
                )

        return key_path.read_text(encoding="utf-8").strip()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()


settings = get_settings()
