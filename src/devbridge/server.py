"""MCP server composition for the local foundation milestone."""

from __future__ import annotations

import logging

from mcp.server import MCPServer

from devbridge import __version__
from devbridge.config import load_settings
from devbridge.logging_config import configure_logging

logger = logging.getLogger(__name__)


def create_server() -> MCPServer:
    """Build the MCP server without starting its transport."""
    settings = load_settings()
    configure_logging(settings.log_level)

    # MCPServer validates log_level; None is not a supported value in SDK 2.x.
    server = MCPServer(settings.app_name, version=__version__, log_level=settings.log_level)

    @server.tool()
    def get_server_status() -> dict[str, str]:
        """Return non-sensitive runtime information about this DevBridge instance."""
        return {
            "name": settings.app_name,
            "version": __version__,
            "stage": "phase-0-foundation",
            "transport": "stdio",
            "workspace_access": "not_implemented",
        }

    logger.info("DevBridge MCP server configured (version=%s).", __version__)
    return server
