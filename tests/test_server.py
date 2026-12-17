import asyncio
import json
import sys

import pytest

from mcp import Client, StdioServerParameters

from devbridge.config import ConfigurationError, ProcessToolSetting, Settings, WorkspaceSetting
from devbridge.server import create_server, create_server_runtime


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
    target.write_bytes("Hello, DevBridge!\nسلام".encode("utf-8"))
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


def test_file_create_opt_in_is_rejected_on_non_windows(monkeypatch, tmp_path) -> None:
    if sys.platform == "win32":
        pytest.skip("Windows create runtime is covered by the Windows integration test.")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    settings = Settings(
        workspaces=(
            WorkspaceSetting(
                "project",
                str(workspace),
                True,
                ("directory.list", "file.read", "file.create"),
            ),
        )
    )
    with pytest.raises(ConfigurationError, match="only by the Windows"):
        create_server_runtime(settings)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows guarded create runtime integration test.")
def test_create_tools_are_registered_only_after_explicit_workspace_opt_in(
    monkeypatch,
    tmp_path,
) -> None:
    local_app_data = tmp_path / "LocalAppData"
    local_app_data.mkdir()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))
    settings = Settings(
        workspaces=(
            WorkspaceSetting(
                "project",
                str(workspace),
                True,
                ("directory.list", "file.read", "file.create"),
            ),
        )
    )
    runtime = create_server_runtime(settings)

    async def exercise() -> None:
        async with Client(runtime.server, raise_exceptions=True) as client:
            tools = await client.list_tools()
            names = {tool.name for tool in tools.tools}
            assert {"prepare_create_file", "commit_create_file"} <= names
            status = await client.call_tool("get_server_status", {})
            assert "phase-2c-approved-create" in status.content[0].text
            assert '"file_create_enabled": "true"' in status.content[0].text

    try:
        asyncio.run(exercise())
    finally:
        runtime.close()

    assert runtime.journal is not None
    assert runtime.journal._state_directory_guard.closed
    assert runtime.approval_store is not None
    assert runtime.approval_store._state_directory_guard.closed


def test_file_replace_and_recovery_opt_in_is_rejected_on_non_windows(tmp_path) -> None:
    if sys.platform == "win32":
        pytest.skip("Windows replace runtime is covered by the Windows integration tests.")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    settings = Settings(
        workspaces=(
            WorkspaceSetting(
                "project",
                str(workspace),
                True,
                (
                    "directory.list",
                    "file.read",
                    "file.replace",
                    "file.recover",
                ),
            ),
        )
    )
    with pytest.raises(ConfigurationError, match="Windows local approval runtime"):
        create_server_runtime(settings)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows replace runtime integration test.")
def test_replace_and_recovery_tools_register_only_after_paired_opt_in(monkeypatch, tmp_path):
    local_app_data = tmp_path / "LocalAppData"
    local_app_data.mkdir()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))
    settings = Settings(
        workspaces=(
            WorkspaceSetting(
                "project",
                str(workspace),
                True,
                (
                    "directory.list",
                    "file.read",
                    "file.replace",
                    "file.recover",
                ),
            ),
        )
    )
    runtime = create_server_runtime(settings)

    async def exercise():
        async with Client(runtime.server, raise_exceptions=True) as client:
            tools = await client.list_tools()
            names = {tool.name for tool in tools.tools}
            assert {
                "prepare_replace_file",
                "commit_replace_file",
                "list_replace_recovery_candidates",
                "prepare_file_recovery",
                "commit_file_recovery",
            } <= names
            status = await client.call_tool("get_server_status", {})
            assert '"file_replace_enabled": "true"' in status.content[0].text
            assert '"file_recovery_enabled": "true"' in status.content[0].text
            assert "phase-2c-approved-replace-with-recovery" in status.content[0].text

    try:
        asyncio.run(exercise())
    finally:
        runtime.close()

    assert runtime.replace_service is not None
    assert runtime.recovery_service is not None
    assert runtime.replace_journal is not None
    assert runtime.replace_journal._guard.closed
    assert runtime.approval_store is not None
    assert runtime.approval_store._state_directory_guard.closed


def test_runtime_rejects_unpaired_replace_grants(tmp_path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    settings = Settings(
        workspaces=(
            WorkspaceSetting(
                "project",
                str(workspace),
                True,
                ("directory.list", "file.read", "file.replace"),
            ),
        )
    )
    with pytest.raises(ConfigurationError, match="file.replace and file.recover must be enabled together"):
        create_server_runtime(settings)


def test_process_execute_grant_requires_operator_defined_tool(tmp_path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    settings = Settings(
        workspaces=(
            WorkspaceSetting(
                "project",
                str(workspace),
                True,
                ("directory.list", "file.read", "process.execute"),
            ),
        )
    )
    with pytest.raises(ConfigurationError, match="requires at least one configured process tool"):
        create_server_runtime(settings)


def test_process_tools_are_not_exposed_without_workspace_opt_in(monkeypatch, tmp_path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    settings = Settings(
        workspaces=(WorkspaceSetting("project", str(workspace)),),
        process_tools=(
            ProcessToolSetting("python", sys.executable, "Run approved Python task", 5.0, 4096),
        ),
    )
    runtime = create_server_runtime(settings)

    async def exercise() -> None:
        async with Client(runtime.server, raise_exceptions=True) as client:
            tools = await client.list_tools()
            names = {tool.name for tool in tools.tools}
            assert "prepare_process_run" not in names
            assert "commit_process_run" not in names
            status = await client.call_tool("get_server_status", {})
            payload = json.loads(status.content[0].text)
            assert payload["process_execution_enabled"] == "false"
            assert payload["process_tool_count"] == "1"

    try:
        asyncio.run(exercise())
    finally:
        runtime.close()
    assert runtime.process_service is None


def test_process_execute_opt_in_is_rejected_on_non_windows(monkeypatch, tmp_path) -> None:
    if sys.platform == "win32":
        pytest.skip("Windows process execution is covered by the Windows MCP integration test.")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    settings = Settings(
        workspaces=(
            WorkspaceSetting(
                "project",
                str(workspace),
                True,
                ("directory.list", "file.read", "process.execute"),
            ),
        ),
        process_tools=(
            ProcessToolSetting("python", sys.executable, "Run approved Python task", 5.0, 4096),
        ),
    )
    with pytest.raises(ConfigurationError, match="Windows local approval runtime"):
        create_server_runtime(settings)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows native process runner integration test.")
def test_process_tools_are_registered_only_after_explicit_workspace_opt_in(
    monkeypatch,
    tmp_path,
) -> None:
    local_app_data = tmp_path / "LocalAppData"
    local_app_data.mkdir()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))
    settings = Settings(
        workspaces=(
            WorkspaceSetting(
                "project",
                str(workspace),
                True,
                ("directory.list", "file.read", "process.execute"),
            ),
        ),
        process_tools=(
            ProcessToolSetting(
                "python",
                sys.executable,
                "Run one approved harmless Python command",
                10.0,
                8192,
            ),
        ),
    )

    def approve_trusted_ui(approval_store, record, presentation):
        assert "Executable SHA-256:" in presentation.preview
        assert "Arguments (exact array):" in presentation.preview
        assert "NOT an operating-system sandbox" in presentation.impact
        assert "returned to the requesting AI client" in presentation.impact
        return approval_store.decide(record.request_id, approved=True)

    monkeypatch.setattr(
        "devbridge.approval_service.request_trusted_approval",
        approve_trusted_ui,
    )
    runtime = create_server_runtime(settings)

    async def exercise() -> None:
        async with Client(runtime.server, raise_exceptions=True) as client:
            tools = await client.list_tools()
            names = {tool.name for tool in tools.tools}
            assert {"prepare_process_run", "commit_process_run"} <= names

            status = await client.call_tool("get_server_status", {})
            status_payload = json.loads(status.content[0].text)
            assert status_payload["process_execution_enabled"] == "true"
            assert status_payload["process_tool_count"] == "1"
            assert "phase-3-approved-process-execution" in status_payload["stage"]

            prepared = await client.call_tool(
                "prepare_process_run",
                {
                    "workspace": "project",
                    "tool_id": "python",
                    "arguments": [
                        "-c",
                        "import os; print('cwd=' + os.getcwd()); print('devbridge-process-ok')",
                    ],
                    "working_directory": "",
                },
            )
            assert prepared.is_error is False
            approval = json.loads(prepared.content[0].text)
            assert approval["state"] == "approved"
            assert str(workspace) in approval["preview"]

            committed = await client.call_tool(
                "commit_process_run",
                {"request_id": approval["request_id"]},
            )
            assert committed.is_error is False
            result = json.loads(committed.content[0].text)
            assert result["exit_code"] == 0
            assert result["timed_out"] is False
            assert "devbridge-process-ok" in result["stdout"]
            assert str(workspace).casefold() in result["stdout"].casefold()

            replay = await client.call_tool(
                "commit_process_run",
                {"request_id": approval["request_id"]},
            )
            replay_payload = json.loads(replay.content[0].text)
            assert replay_payload["error"] == "approval_invalid"

    try:
        asyncio.run(exercise())
    finally:
        runtime.close()

    assert runtime.process_service is not None
    assert runtime.approval_store is not None
    assert runtime.approval_store._state_directory_guard.closed
