import asyncio

from mcp import Client

from devbridge.server import create_server


def test_status_tool_is_registered_and_callable() -> None:
    server = create_server()

    async def exercise() -> None:
        async with Client(server, raise_exceptions=True) as client:
            result = await client.call_tool("get_server_status", {})
            assert result.is_error is False
            assert result.structured_content == {
                "name": "DevBridge MCP",
                "version": "0.1.0",
                "stage": "phase-0-foundation",
                "transport": "stdio",
                "workspace_access": "not_implemented",
            }

    asyncio.run(exercise())
