"""MCP server composition for the local read-only workspace milestone."""

from __future__ import annotations

import logging

from mcp.server import MCPServer

from devbridge import __version__
from devbridge.config import load_settings
from devbridge.errors import DomainError
from devbridge.filesystem import ReadOnlyWorkspaceFiles
from devbridge.logging_config import configure_logging
from devbridge.workspaces import Workspace, WorkspaceRegistry

logger = logging.getLogger(__name__)


def create_server() -> MCPServer:
    """Build the MCP server without starting its transport."""
    settings = load_settings()
    configure_logging(settings.log_level)

    registry = WorkspaceRegistry(
        tuple(Workspace(item.name, item.root, item.enabled) for item in settings.workspaces)
    )
    files = ReadOnlyWorkspaceFiles(registry)

    # MCPServer validates log_level; None is not a supported value in SDK 2.x.
    server = MCPServer(settings.app_name, version=__version__, log_level=settings.log_level)

    @server.tool()
    def get_server_status() -> dict[str, str]:
        """Return non-sensitive runtime information about this DevBridge instance."""
        return {
            "name": settings.app_name,
            "version": __version__,
            "stage": "phase-1-workspace-readonly",
            "transport": "stdio",
            "workspace_access": "read_only",
        }

    @server.tool()
    def list_workspaces() -> list[dict[str, str]]:
        """List enabled workspaces registered in the local configuration."""
        return registry.list_workspaces()

    @server.tool()
    def list_directory(workspace: str, path: str = "") -> dict[str, object]:
        """List one directory level inside a registered workspace; links are never followed."""
        try:
            return files.list_directory(workspace, path)
        except DomainError as exc:
            return {"error": exc.code.value, "message": exc.message}

    @server.tool()
    def read_text_file(workspace: str, path: str) -> dict[str, object]:
        """Read a bounded UTF-8 text file inside a registered workspace."""
        try:
            return files.read_text_file(workspace, path)
        except DomainError as exc:
            return {"error": exc.code.value, "message": exc.message}

    logger.info(
        "DevBridge MCP server configured (version=%s, enabled_workspaces=%d).",
        __version__,
        len(registry.list_workspaces()),
    )
    return server
