import asyncio
import sys

from mcp import Client, StdioServerParameters

from devbridge.server import create_server


def test_status_tool_is_registered_and_callable_in_process() -> None:
    server = create_server()

    async def exercise() -> None:
        async with Client(server, raise_exceptions=True) as client:
            result = await client.call_tool("get_server_status", {})
            assert result.is_error is False
            assert result.content
            assert "phase-0-foundation" in result.content[0].text
            assert "workspace_access" in result.content[0].text

    asyncio.run(exercise())


def test_server_starts_over_stdio_as_a_subprocess() -> None:
    parameters = StdioServerParameters(
        command=sys.executable,
        args=["-m", "devbridge"],
    )

    async def exercise() -> None:
        async with Client(parameters) as client:
            tools = await client.list_tools()
            assert [tool.name for tool in tools.tools] == ["get_server_status"]

            result = await client.call_tool("get_server_status", {})
            assert result.is_error is False
            assert result.content
            assert "stdio" in result.content[0].text

    asyncio.run(exercise())
