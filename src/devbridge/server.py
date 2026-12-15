"""MCP server composition for the local read-only workspace milestone."""
from __future__ import annotations

import logging

from mcp.server import MCPServer

from devbridge import __version__
from devbridge.authorization import WorkspaceOperation, WorkspacePolicy
from devbridge.config import load_settings
from devbridge.errors import DomainError
from devbridge.filesystem import ReadOnlyWorkspaceFiles
from devbridge.identity import LocalIdentityProvider
from devbridge.logging_config import configure_logging
from devbridge.text_file_service import WorkspaceTextReadService
from devbridge.workspaces import Workspace, WorkspaceRegistry

logger = logging.getLogger(__name__)


def create_server() -> MCPServer:
    """Build the MCP server with one process-scoped identity and read-only grants."""
    settings = load_settings()
    configure_logging(settings.log_level)

    registry = WorkspaceRegistry(
        tuple(Workspace(item.name, item.root, item.enabled) for item in settings.workspaces)
    )
    files = ReadOnlyWorkspaceFiles(registry)
    identity = LocalIdentityProvider()
    policy = WorkspacePolicy.read_only(
        identity,
        (item["name"] for item in registry.list_workspaces()),
    )
    text_reader = WorkspaceTextReadService(identity, policy, registry)

    # MCPServer validates log_level; None is not a supported value in SDK 2.x.
    server = MCPServer(settings.app_name, version=__version__, log_level=settings.log_level)

    @server.tool()
    def get_server_status() -> dict[str, str]:
        """Return non-sensitive runtime information about this DevBridge instance."""
        return {
            "name": settings.app_name,
            "version": __version__,
            "stage": "phase-2c-authorized-mcp-text-read",
            "transport": identity.context.transport.value,
            "identity_assurance": identity.context.identity_assurance.value,
            "session_scope": "server_process",
            "workspace_access": "read_only",
            "workspace_policy_version": policy.policy_version,
        }

    @server.tool()
    def list_workspaces() -> list[dict[str, str]]:
        """List enabled workspaces registered in the local configuration."""
        policy.authorize_workspace_listing(identity.context)
        return registry.list_workspaces()

    @server.tool()
    def list_directory(workspace: str, path: str = "") -> dict[str, object]:
        """List one directory level inside a registered workspace; links are never followed."""
        try:
            policy.authorize(identity.context, workspace, WorkspaceOperation.DIRECTORY_LIST)
            return files.list_directory(workspace, path)
        except DomainError as exc:
            return {"error": exc.code.value, "message": exc.message}

    @server.tool()
    def read_text_file(workspace: str, path: str) -> dict[str, object]:
        """Read a bounded UTF-8 text file through the authorized workspace service."""
        try:
            return text_reader.read_text_file(identity.context, workspace, path)
        except DomainError as exc:
            return {"error": exc.code.value, "message": exc.message}

    logger.info(
        "DevBridge MCP server configured (version=%s, enabled_workspaces=%d).",
        __version__,
        len(registry.list_workspaces()),
    )
    return server
