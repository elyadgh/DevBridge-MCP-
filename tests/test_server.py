from devbridge.server import create_server


def test_server_factory_returns_mcp_server() -> None:
    server = create_server()
    assert server.name == "DevBridge MCP"
