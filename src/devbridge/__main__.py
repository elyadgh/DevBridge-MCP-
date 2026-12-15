"""Command-line entry point."""

from devbridge.server import create_server_runtime


def main() -> None:
    """Start the local MCP server over stdio and release managed resources on shutdown."""
    with create_server_runtime() as runtime:
        runtime.server.run()


if __name__ == "__main__":
    main()
