import asyncio

from mcp import Client

from devbridge.server import create_server


def test_status_tool_is_registered_and_callable() -> None:
    server = create_server()

    async def exercise() -> None:
        async with Client(server, raise_exceptions=True) as client:
            result = await client.call_tool("get_server_status", {})
            assert result.is_error is False
            assert result.content
            assert "phase-0-foundation" in result.content[0].text
            assert "workspace_access" in result.content[0].text

    asyncio.run(exercise())
