"""Small, fail-closed configuration loader for the local MVP."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass
from pathlib import Path

_ALLOWED_LOG_LEVELS = {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}


class ConfigurationError(ValueError):
    """Raised when the application configuration is invalid."""


@dataclass(frozen=True, slots=True)
class Settings:
    app_name: str = "DevBridge MCP"
    log_level: str = "INFO"


def load_settings(config_path: str | Path | None = None) -> Settings:
    """Load TOML settings, with DEVBRIDGE_CONFIG selecting the optional file.

    Environment variables intentionally contain configuration only in this phase;
    secrets and client credentials are not implemented yet.
    """
    selected_path = config_path or os.environ.get("DEVBRIDGE_CONFIG")
    if selected_path is None:
        return Settings()

    path = Path(selected_path).expanduser()
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise ConfigurationError(f"Cannot read configuration file: {path}") from exc

    if len(raw_bytes) > 64 * 1024:
        raise ConfigurationError("Configuration file exceeds the 64 KiB limit.")

    try:
        data = tomllib.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ConfigurationError("Configuration file must be valid UTF-8 TOML.") from exc

    if not isinstance(data, dict):
        raise ConfigurationError("Configuration root must be a TOML table.")

    app = data.get("app", {})
    if not isinstance(app, dict):
        raise ConfigurationError("'app' must be a TOML table.")

    unknown_sections = set(data) - {"app"}
    unknown_app_keys = set(app) - {"name", "log_level"}
    if unknown_sections or unknown_app_keys:
        raise ConfigurationError("Configuration contains unsupported keys.")

    app_name = app.get("name", "DevBridge MCP")
    log_level = app.get("log_level", "INFO")

    if not isinstance(app_name, str) or not app_name.strip():
        raise ConfigurationError("'app.name' must be a non-empty string.")
    if not isinstance(log_level, str) or log_level.upper() not in _ALLOWED_LOG_LEVELS:
        raise ConfigurationError("'app.log_level' must be a valid logging level.")

    return Settings(app_name=app_name.strip(), log_level=log_level.upper())
