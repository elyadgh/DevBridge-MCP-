import asyncio
import json
import sys

from mcp import Client, StdioServerParameters

from devbridge.config import Settings, WorkspaceSetting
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
            assert "phase-2c-authorized-mcp-text-read" in result.content[0].text
            assert "local_process_boundary" in result.content[0].text
            assert "server_process" in result.content[0].text

    asyncio.run(exercise())


def test_read_text_file_tool_uses_authorized_service(monkeypatch, tmp_path) -> None:
    target = tmp_path / "hello.txt"
    target.write_text("Hello, DevBridge!\nسلام", encoding="utf-8")
    monkeypatch.setattr(
        "devbridge.server.load_settings",
        lambda: Settings(workspaces=(WorkspaceSetting("project", str(tmp_path)),)),
    )
    server = create_server()

    async def exercise() -> None:
        async with Client(server, raise_exceptions=True) as client:
            result = await client.call_tool(
                "read_text_file",
                {"workspace": "project", "path": "hello.txt"},
            )
            assert result.is_error is False
            payload = json.loads(result.content[0].text)
            assert payload == {
                "workspace": "project",
                "path": "hello.txt",
                "size_bytes": len("Hello, DevBridge!\nسلام".encode("utf-8")),
                "content": "Hello, DevBridge!\nسلام",
            }

    asyncio.run(exercise())


def test_read_text_file_tool_maps_service_errors(monkeypatch, tmp_path) -> None:
    (tmp_path / "invalid.txt").write_bytes(b"\xff\xfe")
    monkeypatch.setattr(
        "devbridge.server.load_settings",
        lambda: Settings(workspaces=(WorkspaceSetting("project", str(tmp_path)),)),
    )
    server = create_server()

    async def exercise() -> None:
        async with Client(server, raise_exceptions=True) as client:
            result = await client.call_tool(
                "read_text_file",
                {"workspace": "project", "path": "invalid.txt"},
            )
            assert result.is_error is False
            payload = json.loads(result.content[0].text)
            assert payload["error"] == "invalid_argument"
            assert payload["message"] == "File is not valid UTF-8 text."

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
