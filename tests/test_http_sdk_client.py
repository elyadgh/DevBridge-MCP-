"""End-to-end interoperability test using the official MCP Python SDK client."""

import asyncio
import json
import socket
from contextlib import suppress

import httpx2
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from devbridge.client_registry import ClientRegistryStore
from devbridge.config import Settings, WorkspaceSetting
from devbridge.credentials import issue_credential
from devbridge.http_transport import create_http_app


def _provision(registry: ClientRegistryStore, workspace: str):
    issued = issue_credential()
    registry.provision_client(
        client_id="sdk-integration-client",
        display_label="SDK integration test",
        credential_id=issued.credential_id,
        secret_digest=issued.secret_digest,
        expires_at=None,
    )
    registry.set_workspace_grants(
        "sdk-integration-client",
        {workspace: ["directory.list", "file.read"]},
    )
    return issued


async def _exercise_official_sdk_client(app, bearer_token: str, registry: ClientRegistryStore):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    sock.setblocking(False)
    port = sock.getsockname()[1]

    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=port, lifespan="on", log_level="critical")
    )
    server_task = asyncio.create_task(server.serve(sockets=[sock]))

    try:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + 10
        while not server.started:
            if server_task.done():
                await server_task
                raise RuntimeError("Uvicorn exited before the HTTP test server started.")
            if loop.time() >= deadline:
                raise TimeoutError("Timed out waiting for the HTTP test server to start.")
            await asyncio.sleep(0.01)

        # The app deliberately accepts only its fixed loopback Host values. The socket
        # uses an ephemeral port to avoid collisions; this Host header exercises the
        # same local-host policy without widening the production allowlist.
        async with httpx2.AsyncClient(
            base_url=f"http://127.0.0.1:{port}",
            headers={
                "Host": "127.0.0.1:8765",
                "Authorization": f"Bearer {bearer_token}",
            },
            timeout=httpx2.Timeout(30.0, read=300.0),
        ) as http_client:
            created = await http_client.post("/session")
            assert created.status_code == 200, created.text
            devbridge_session_id = created.json()["session_id"]
            http_client.headers["X-DevBridge-Session"] = devbridge_session_id

            transport = streamable_http_client(
                f"http://127.0.0.1:{port}/mcp",
                http_client=http_client,
            )
            async with Client(transport) as client:
                tool_result = await client.list_tools()
                tool_names = {tool.name for tool in tool_result.tools}
                assert {
                    "get_server_status",
                    "list_workspaces",
                    "list_directory",
                    "read_text_file",
                } <= tool_names
                assert not any(
                    name.startswith(("prepare_", "commit_")) for name in tool_names
                )

                status = await client.call_tool("get_server_status", {})
                status_payload = json.loads(status.content[0].text)
                assert status_payload["mutations_enabled"] == "false"
                assert status_payload["transport"] == "authenticated_client"

                workspaces = await client.call_tool("list_workspaces", {})
                workspace_payload = [
                    json.loads(item.text) for item in workspaces.content
                ]
                assert {"name": "project"} in workspace_payload

                file_result = await client.call_tool(
                    "read_text_file",
                    {"workspace": "project", "path": "hello.txt"},
                )
                file_payload = json.loads(file_result.content[0].text)
                assert file_payload["content"] == "read through the official SDK"

            closed = await http_client.delete("/session")
            assert closed.status_code == 204, closed.text
    finally:
        server.should_exit = True
        try:
            await asyncio.wait_for(server_task, timeout=10)
        except asyncio.TimeoutError:
            server.force_exit = True
            server_task.cancel()
            with suppress(asyncio.CancelledError):
                await server_task
        finally:
            sock.close()
            registry.close()


def test_official_mcp_python_sdk_client_uses_devbridge_http_session(tmp_path):
    workspace = tmp_path / "project"
    workspace.mkdir()
    (workspace / "hello.txt").write_text(
        "read through the official SDK",
        encoding="utf-8",
    )

    registry = ClientRegistryStore(tmp_path / "clients.sqlite3")
    issued = _provision(registry, "project")
    settings = Settings(
        workspaces=(WorkspaceSetting("project", str(workspace)),),
    )
    app = create_http_app(settings, registry_store=registry)

    asyncio.run(_exercise_official_sdk_client(app, issued.bearer_token, registry))
