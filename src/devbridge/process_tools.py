"""Immutable, server-owned registry of configured process executables.

The model can select a registered tool ID, but cannot choose or replace its
executable path. This registry does not itself authorize execution.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from pathlib import PureWindowsPath
from types import MappingProxyType

from devbridge.config import ProcessToolSetting
from devbridge.errors import DomainError, ErrorCode


_TOOL_ID = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
_MAX_TOOLS = 32
_MAX_OUTPUT_BYTES = 1024 * 1024


class ProcessToolRegistry:
    """Validate and expose an immutable set of operator-configured process tools."""

    def __init__(self, tools: tuple[ProcessToolSetting, ...] = ()) -> None:
        if not isinstance(tools, tuple):
            raise TypeError("tools must be a tuple of ProcessToolSetting values.")
        if len(tools) > _MAX_TOOLS:
            raise ValueError(f"At most {_MAX_TOOLS} process tools may be registered.")
        normalized: dict[str, ProcessToolSetting] = {}
        for tool in tools:
            if not isinstance(tool, ProcessToolSetting):
                raise TypeError("tools must contain only ProcessToolSetting values.")
            if not isinstance(tool.name, str) or not _TOOL_ID.fullmatch(tool.name):
                raise ValueError("Process tool ID is invalid.")
            if not isinstance(tool.executable, str):
                raise ValueError("Process tool executable path is invalid.")
            path = PureWindowsPath(tool.executable)
            components = tool.executable[3:].split("\\") if len(tool.executable) >= 3 else ()
            if (
                len(tool.executable) > 2048
                or not path.is_absolute()
                or not path.drive
                or tool.executable.startswith("\\\\")
                or "/" in tool.executable
                or path.is_reserved()
                or not components
                or any(
                    not part
                    or part in {".", ".."}
                    or part.endswith((".", " "))
                    or ":" in part
                    for part in components
                )
                or any(unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"} for char in tool.executable)
            ):
                raise ValueError("Process tool executable path is invalid.")
            if (
                not isinstance(tool.description, str)
                or not tool.description.strip()
                or len(tool.description) > 256
                or any(unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"} for char in tool.description)
            ):
                raise ValueError("Process tool description is invalid.")
            if (
                not isinstance(tool.timeout_seconds, (int, float))
                or isinstance(tool.timeout_seconds, bool)
                or not 0.05 <= tool.timeout_seconds <= 30
            ):
                raise ValueError("Process tool timeout is invalid.")
            if (
                not isinstance(tool.max_output_bytes, int)
                or isinstance(tool.max_output_bytes, bool)
                or not 1 <= tool.max_output_bytes <= _MAX_OUTPUT_BYTES
            ):
                raise ValueError("Process tool output limit is invalid.")
            if tool.name in normalized:
                raise ValueError("Process tool IDs must be unique.")
            normalized[tool.name] = tool
        self._tools = MappingProxyType(normalized)
        canonical = [
            {
                "name": tool.name,
                "executable": tool.executable,
                "description": tool.description,
                "timeout_seconds": tool.timeout_seconds,
                "max_output_bytes": tool.max_output_bytes,
            }
            for tool in sorted(normalized.values(), key=lambda item: item.name)
        ]
        encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        self._version = hashlib.sha256(encoded.encode("ascii")).hexdigest()

    @property
    def version(self) -> str:
        """Stable hash of the complete operator-owned tool registry."""
        return self._version

    def get(self, name: str) -> ProcessToolSetting:
        if not isinstance(name, str) or not name:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "A configured process tool ID is required.")
        tool = self._tools.get(name)
        if tool is None:
            raise DomainError(ErrorCode.NOT_FOUND, "The requested process tool is not configured.")
        return tool

    def list_tools(self) -> tuple[ProcessToolSetting, ...]:
        """Return immutable tool settings for trusted local composition only."""
        return tuple(sorted(self._tools.values(), key=lambda item: item.name))
