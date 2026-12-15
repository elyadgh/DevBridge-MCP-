import asyncio
import sys

from mcp import Client, StdioServerParameters

from devbridge.server import create_server


def test_status_and_workspace_tools_are_registered_in_process() -> None:
    server = create_server()

    async def exercise() -> None:
        async with Client(server, raise_exceptions=True) as client:
            tools = await client.list_tools()
            names = {tool.name for tool in tools.tools}
            assert {"get_server_status", "list_workspaces", "list_directory", "read_text_file"} <= names
            assert not any("approv" in name or "write" in name or "delete" in name for name in names)
            result = await client.call_tool("get_server_status", {})
            assert result.is_error is False
            assert result.content
            assert "phase-2c-local-identity-policy" in result.content[0].text
            assert "local_process_boundary" in result.content[0].text
            assert "server_process" in result.content[0].text

    asyncio.run(exercise())


def test_server_starts_over_stdio_as_a_subprocess() -> None:
    parameters = StdioServerParameters(
        command=sys.executable,
        args=["-m", "devbridge"],
    )

    async def exercise() -> None:
        async with Client(parameters) as client:
            tools = await client.list_tools()
            names = {tool.name for tool in tools.tools}
            assert {"get_server_status", "list_workspaces", "list_directory", "read_text_file"} <= names

            result = await client.call_tool("get_server_status", {})
            assert result.is_error is False
            assert result.content
            assert "stdio" in result.content[0].text

    asyncio.run(exercise())
