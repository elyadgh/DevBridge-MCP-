"""Immutable, server-owned registry of configured process executables.

The model can select a registered tool ID, but cannot choose or replace its
executable path. This registry does not itself authorize execution.
"""
from __future__ import annotations

import hashlib
import json
from types import MappingProxyType

from devbridge.config import ProcessToolSetting
from devbridge.errors import DomainError, ErrorCode


class ProcessToolRegistry:
    """Validate and expose an immutable set of operator-configured process tools."""

    def __init__(self, tools: tuple[ProcessToolSetting, ...] = ()) -> None:
        if not isinstance(tools, tuple):
            raise TypeError("tools must be a tuple of ProcessToolSetting values.")
        normalized: dict[str, ProcessToolSetting] = {}
        for tool in tools:
            if not isinstance(tool, ProcessToolSetting):
                raise TypeError("tools must contain only ProcessToolSetting values.")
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
