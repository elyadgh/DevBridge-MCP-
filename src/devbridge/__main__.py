"""Command-line entry point."""

from devbridge.server import create_server


def main() -> None:
    """Start the local MCP server over stdio."""
    server = create_server()
    server.run()


if __name__ == "__main__":
    main()
