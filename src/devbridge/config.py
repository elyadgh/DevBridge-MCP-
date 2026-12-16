"""Small, fail-closed configuration loader for the local MVP."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass
from pathlib import Path

_ALLOWED_LOG_LEVELS = {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}
_ALLOWED_WORKSPACE_OPERATIONS = {"directory.list", "file.read", "file.create", "file.replace", "file.recover"}
_DEFAULT_WORKSPACE_OPERATIONS = ("directory.list", "file.read")


class ConfigurationError(ValueError):
    """Raised when the application configuration is invalid."""


@dataclass(frozen=True, slots=True)
class WorkspaceSetting:
    name: str
    root: str
    enabled: bool = True
    operations: tuple[str, ...] = _DEFAULT_WORKSPACE_OPERATIONS


@dataclass(frozen=True, slots=True)
class Settings:
    app_name: str = "DevBridge MCP"
    log_level: str = "INFO"
    workspaces: tuple[WorkspaceSetting, ...] = ()


def load_settings(config_path: str | Path | None = None) -> Settings:
    """Load bounded TOML settings. Secrets and client credentials are not supported yet."""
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
    workspaces = data.get("workspaces", {})
    if not isinstance(app, dict) or not isinstance(workspaces, dict):
        raise ConfigurationError("'app' and 'workspaces' must be TOML tables.")
    unknown_sections = set(data) - {"app", "workspaces"}
    unknown_app_keys = set(app) - {"name", "log_level"}
    if unknown_sections or unknown_app_keys:
        raise ConfigurationError("Configuration contains unsupported keys.")

    app_name = app.get("name", "DevBridge MCP")
    log_level = app.get("log_level", "INFO")
    if not isinstance(app_name, str) or not app_name.strip():
        raise ConfigurationError("'app.name' must be a non-empty string.")
    if not isinstance(log_level, str) or log_level.upper() not in _ALLOWED_LOG_LEVELS:
        raise ConfigurationError("'app.log_level' must be a valid logging level.")

    configured_workspaces: list[WorkspaceSetting] = []
    for name, value in workspaces.items():
        if not isinstance(name, str) or not name.strip() or not isinstance(value, dict):
            raise ConfigurationError("Each workspace must be a named TOML table.")
        if set(value) - {"root", "enabled", "operations"}:
            raise ConfigurationError(f"Workspace '{name}' contains unsupported keys.")
        root = value.get("root")
        enabled = value.get("enabled", True)
        if not isinstance(root, str) or not root.strip():
            raise ConfigurationError(f"Workspace '{name}' requires a non-empty root path.")
        if not isinstance(enabled, bool):
            raise ConfigurationError(f"Workspace '{name}'.enabled must be boolean.")
        operations = value.get("operations", list(_DEFAULT_WORKSPACE_OPERATIONS))
        if (
            not isinstance(operations, list)
            or not operations
            or any(not isinstance(item, str) or not item.strip() for item in operations)
        ):
            raise ConfigurationError(
                f"Workspace '{name}'.operations must be a non-empty array of operation names."
            )
        normalized_operations = tuple(item.strip() for item in operations)
        if len(set(normalized_operations)) != len(normalized_operations):
            raise ConfigurationError(f"Workspace '{name}'.operations must not contain duplicates.")
        unsupported_operations = set(normalized_operations) - _ALLOWED_WORKSPACE_OPERATIONS
        if unsupported_operations:
            raise ConfigurationError(
                f"Workspace '{name}' requests unsupported operations: "
                + ", ".join(sorted(unsupported_operations))
            )
        operation_set = set(normalized_operations)
        if ("file.replace" in operation_set) != ("file.recover" in operation_set):
            raise ConfigurationError(
                f"Workspace '{name}' must enable file.replace and file.recover together."
            )
        configured_workspaces.append(
            WorkspaceSetting(name.strip(), root.strip(), enabled, normalized_operations)
        )

    return Settings(
        app_name=app_name.strip(),
        log_level=log_level.upper(),
        workspaces=tuple(configured_workspaces),
    )
