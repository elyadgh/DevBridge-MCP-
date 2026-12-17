"""Small, fail-closed configuration loader for the local MVP."""

from __future__ import annotations

import os
import re
import tomllib
import unicodedata
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath

_ALLOWED_LOG_LEVELS = {"CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"}
_ALLOWED_WORKSPACE_OPERATIONS = {
    "directory.list",
    "file.read",
    "file.create",
    "file.replace",
    "file.recover",
    "process.execute",
}
_DEFAULT_WORKSPACE_OPERATIONS = ("directory.list", "file.read")
_PROCESS_TOOL_ID = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
_MAX_PROCESS_TOOLS = 32
_MAX_PROCESS_OUTPUT_BYTES = 1024 * 1024


class ConfigurationError(ValueError):
    """Raised when the application configuration is invalid."""


@dataclass(frozen=True, slots=True)
class WorkspaceSetting:
    name: str
    root: str
    enabled: bool = True
    operations: tuple[str, ...] = _DEFAULT_WORKSPACE_OPERATIONS


@dataclass(frozen=True, slots=True)
class ProcessToolSetting:
    """Operator-defined executable entry; it never comes from an MCP argument."""

    name: str
    executable: str
    description: str
    timeout_seconds: float = 30.0
    max_output_bytes: int = 256 * 1024


@dataclass(frozen=True, slots=True)
class Settings:
    app_name: str = "DevBridge MCP"
    log_level: str = "INFO"
    workspaces: tuple[WorkspaceSetting, ...] = ()
    process_tools: tuple[ProcessToolSetting, ...] = ()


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
    process_tools = data.get("process_tools", {})
    if (
        not isinstance(app, dict)
        or not isinstance(workspaces, dict)
        or not isinstance(process_tools, dict)
    ):
        raise ConfigurationError("'app', 'workspaces', and 'process_tools' must be TOML tables.")
    unknown_sections = set(data) - {"app", "workspaces", "process_tools"}
    unknown_app_keys = set(app) - {"name", "log_level"}
    if unknown_sections or unknown_app_keys:
        raise ConfigurationError("Configuration contains unsupported keys.")

    app_name = app.get("name", "DevBridge MCP")
    log_level = app.get("log_level", "INFO")
    if not isinstance(app_name, str) or not app_name.strip():
        raise ConfigurationError("'app.name' must be a non-empty string.")
    if not isinstance(log_level, str) or log_level.upper() not in _ALLOWED_LOG_LEVELS:
        raise ConfigurationError("'app.log_level' must be a valid logging level.")

    configured_process_tools: list[ProcessToolSetting] = []
    if len(process_tools) > _MAX_PROCESS_TOOLS:
        raise ConfigurationError(f"At most {_MAX_PROCESS_TOOLS} process tools may be configured.")
    for name, value in process_tools.items():
        if (
            not isinstance(name, str)
            or not _PROCESS_TOOL_ID.fullmatch(name)
            or not isinstance(value, dict)
        ):
            raise ConfigurationError("Each process tool must use a valid lower-case ID and a TOML table.")
        if set(value) - {"executable", "description", "timeout_seconds", "max_output_bytes"}:
            raise ConfigurationError(f"Process tool '{name}' contains unsupported keys.")
        executable = value.get("executable")
        description = value.get("description", name)
        timeout_seconds = value.get("timeout_seconds", 30.0)
        max_output_bytes = value.get("max_output_bytes", 256 * 1024)
        if (
            not isinstance(executable, str)
            or not executable.strip()
            or len(executable) > 2048
            or any(unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"} for char in executable)
        ):
            raise ConfigurationError(f"Process tool '{name}' requires a valid absolute executable path.")
        windows_path = PureWindowsPath(executable)
        raw_components = executable[3:].split("\\") if len(executable) >= 3 else ()
        if (
            not windows_path.is_absolute()
            or not windows_path.drive
            or executable.startswith("\\\\")
            or "/" in executable
            or windows_path.is_reserved()
            or not raw_components
            or any(
                not part
                or part in {".", ".."}
                or part.endswith((".", " "))
                or ":" in part
                for part in raw_components
            )
        ):
            raise ConfigurationError(
                f"Process tool '{name}' executable must be an absolute local Windows path without traversal or ADS."
            )
        if (
            not isinstance(description, str)
            or not description.strip()
            or len(description) > 256
            or any(unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"} for char in description)
        ):
            raise ConfigurationError(f"Process tool '{name}' description must be a non-empty string up to 256 characters.")
        if (
            not isinstance(timeout_seconds, (int, float))
            or isinstance(timeout_seconds, bool)
            or not 0.05 <= timeout_seconds <= 30
        ):
            raise ConfigurationError(f"Process tool '{name}' timeout_seconds must be between 0.05 and 30.")
        if (
            not isinstance(max_output_bytes, int)
            or isinstance(max_output_bytes, bool)
            or not 1 <= max_output_bytes <= _MAX_PROCESS_OUTPUT_BYTES
        ):
            raise ConfigurationError(f"Process tool '{name}' max_output_bytes must be between 1 and 1048576.")
        configured_process_tools.append(
            ProcessToolSetting(
                name=name,
                executable=executable.strip(),
                description=description.strip(),
                timeout_seconds=float(timeout_seconds),
                max_output_bytes=max_output_bytes,
            )
        )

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

    if (
        not configured_process_tools
        and any(
            item.enabled and "process.execute" in item.operations
            for item in configured_workspaces
        )
    ):
        raise ConfigurationError(
            "A workspace cannot grant process.execute without at least one configured process tool."
        )

    return Settings(
        app_name=app_name.strip(),
        log_level=log_level.upper(),
        workspaces=tuple(configured_workspaces),
        process_tools=tuple(configured_process_tools),
    )
