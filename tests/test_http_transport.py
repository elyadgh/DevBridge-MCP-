import json

from starlette.testclient import TestClient

from devbridge.client_registry import ClientRegistryStore
from devbridge.config import Settings, WorkspaceSetting
from devbridge.credentials import issue_credential
from devbridge.http_transport import create_http_app


def _provision(registry: ClientRegistryStore, client_id: str, workspace: str):
    issued = issue_credential()
    registry.provision_client(
        client_id=client_id,
        display_label=client_id,
        credential_id=issued.credential_id,
        secret_digest=issued.secret_digest,
        expires_at=None,
    )
    registry.set_workspace_grants(
        client_id,
        {workspace: ["directory.list", "file.read"]},
    )
    return issued


def _jsonrpc_response(response):
    content_type = response.headers.get("content-type", "")
    if "application/json" in content_type:
        return response.json()
    for line in response.text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[6:])
    raise AssertionError(f"No JSON-RPC payload in response: {response.text!r}")


def _mcp_headers(token: str, session_id: str, mcp_session_id: str | None = None):
    headers = {
        "Authorization": f"Bearer {token}",
        "X-DevBridge-Session": session_id,
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    if mcp_session_id:
        headers["Mcp-Session-Id"] = mcp_session_id
        headers["Mcp-Protocol-Version"] = "2025-03-26"
    return headers


def _initialize_mcp(http: TestClient, token: str, session_id: str):
    headers = _mcp_headers(token, session_id)
    response = http.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "devbridge-lifecycle-test", "version": "1.0"},
            },
        },
    )
    assert response.status_code == 200, response.text
    return _mcp_headers(token, session_id, response.headers.get("mcp-session-id"))


def test_http_runtime_authenticates_each_request_and_exposes_read_only_tools(tmp_path):
    workspace = tmp_path / "project"
    workspace.mkdir()
    target = workspace / "hello.txt"
    target.write_text("hello from HTTP", encoding="utf-8")

    registry = ClientRegistryStore(tmp_path / "clients.sqlite3")
    client_a = _provision(registry, "client-a", "project")
    client_b = _provision(registry, "client-b", "other-project")
    settings = Settings(
        workspaces=(WorkspaceSetting("project", str(workspace)),),
    )
    app = create_http_app(settings, registry_store=registry)

    with TestClient(app, base_url="http://127.0.0.1:8765") as http:
        assert http.post("/session").status_code == 401

        bad_host = http.post(
            "/session",
            headers={
                "Host": "attacker.example",
                "Authorization": f"Bearer {client_a.bearer_token}",
            },
        )
        assert bad_host.status_code == 421

        bad_origin = http.post(
            "/session",
            headers={
                "Origin": "https://attacker.example",
                "Authorization": f"Bearer {client_a.bearer_token}",
            },
        )
        assert bad_origin.status_code == 403

        duplicate_auth = http.post(
            "/session",
            headers=[
                ("Authorization", f"Bearer {client_a.bearer_token}"),
                ("Authorization", f"Bearer {client_a.bearer_token}"),
            ],
        )
        assert duplicate_auth.status_code == 401

        created_a = http.post(
            "/session",
            headers={"Authorization": f"Bearer {client_a.bearer_token}"},
        )
        assert created_a.status_code == 200
        assert created_a.headers["cache-control"] == "no-store"
        session_a = created_a.json()["session_id"]

        created_b = http.post(
            "/session",
            headers={"Authorization": f"Bearer {client_b.bearer_token}"},
        )
        assert created_b.status_code == 200
        session_b = created_b.json()["session_id"]
        assert session_a != session_b

        assert http.post(
            "/mcp",
            headers={"Authorization": f"Bearer {client_a.bearer_token}"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        ).status_code == 401

        initialize = http.post(
            "/mcp",
            headers=_mcp_headers(client_a.bearer_token, session_a),
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "devbridge-test", "version": "1.0"},
                },
            },
        )
        assert initialize.status_code == 200
        initialize_payload = _jsonrpc_response(initialize)
        assert initialize_payload["result"]["serverInfo"]["name"]

        mcp_session_id = initialize.headers.get("mcp-session-id")
        headers = _mcp_headers(client_a.bearer_token, session_a, mcp_session_id)
        listed = http.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        assert listed.status_code == 200
        tool_names = {item["name"] for item in _jsonrpc_response(listed)["result"]["tools"]}
        assert {"get_server_status", "list_workspaces", "list_directory", "read_text_file"} <= tool_names
        assert not any(name.startswith(("prepare_", "commit_")) for name in tool_names)

        workspaces = http.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "list_workspaces", "arguments": {}},
            },
        )
        assert workspaces.status_code == 200
        workspace_result = _jsonrpc_response(workspaces)["result"]
        workspace_payload = [
            json.loads(item["text"])
            for item in workspace_result["content"]
        ]
        assert workspace_payload == [{"name": "project"}]

        read = http.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "read_text_file",
                    "arguments": {"workspace": "project", "path": "hello.txt"},
                },
            },
        )
        assert read.status_code == 200
        result = _jsonrpc_response(read)["result"]
        payload = json.loads(result["content"][0]["text"])
        assert payload["content"] == "hello from HTTP"

        cross_client = http.post(
            "/mcp",
            headers=_mcp_headers(client_b.bearer_token, session_a, mcp_session_id),
            json={"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}},
        )
        assert cross_client.status_code == 401

        closed = http.delete(
            "/session",
            headers=_mcp_headers(client_a.bearer_token, session_a),
        )
        assert closed.status_code == 204

        after_close = http.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 5, "method": "tools/list", "params": {}},
        )
        assert after_close.status_code == 401

    registry.close()


def test_session_endpoint_returns_service_unavailable_when_registry_is_down(tmp_path):
    workspace = tmp_path / "project"
    workspace.mkdir()
    registry = ClientRegistryStore(tmp_path / "clients.sqlite3")
    client = _provision(registry, "client-a", "project")
    app = create_http_app(
        Settings(workspaces=(WorkspaceSetting("project", str(workspace)),)),
        registry_store=registry,
    )

    def unavailable(_token):
        from devbridge.client_authentication import ClientAuthenticationError
        raise ClientAuthenticationError(
            "Client authentication is temporarily unavailable.",
            unavailable=True,
        )

    app._sessions._authentication.authenticate = unavailable
    with TestClient(app, base_url="http://127.0.0.1:8765") as http:
        response = http.post(
            "/session",
            headers={"Authorization": f"Bearer {client.bearer_token}"},
        )
        assert response.status_code == 503
        assert response.json()["error"] == "service_unavailable"
    registry.close()


def test_revoked_credential_invalidates_existing_http_session(tmp_path):
    workspace = tmp_path / "project"
    workspace.mkdir()
    registry = ClientRegistryStore(tmp_path / "clients.sqlite3")
    client = _provision(registry, "client-a", "project")
    app = create_http_app(
        Settings(workspaces=(WorkspaceSetting("project", str(workspace)),)),
        registry_store=registry,
    )

    with TestClient(app, base_url="http://127.0.0.1:8765") as http:
        created = http.post(
            "/session",
            headers={"Authorization": f"Bearer {client.bearer_token}"},
        )
        assert created.status_code == 200
        session_id = created.json()["session_id"]
        headers = _initialize_mcp(http, client.bearer_token, session_id)

        registry.revoke_credential(client.credential_id)

        revoked = http.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        assert revoked.status_code == 401
        assert app._sessions.active_session_count == 0

    registry.close()


def test_workspace_grant_revocation_applies_to_existing_http_session(tmp_path):
    workspace = tmp_path / "project"
    workspace.mkdir()
    (workspace / "secret.txt").write_text("must become inaccessible", encoding="utf-8")
    registry = ClientRegistryStore(tmp_path / "clients.sqlite3")
    client = _provision(registry, "client-a", "project")
    app = create_http_app(
        Settings(workspaces=(WorkspaceSetting("project", str(workspace)),)),
        registry_store=registry,
    )

    with TestClient(app, base_url="http://127.0.0.1:8765") as http:
        created = http.post(
            "/session",
            headers={"Authorization": f"Bearer {client.bearer_token}"},
        )
        assert created.status_code == 200
        headers = _initialize_mcp(http, client.bearer_token, created.json()["session_id"])

        before = http.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "list_workspaces", "arguments": {}},
            },
        )
        assert before.status_code == 200
        before_payload = _jsonrpc_response(before)["result"]["content"]
        assert json.loads(before_payload[0]["text"]) == {"name": "project"}

        registry.set_workspace_grants("client-a", {})

        after = http.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "list_workspaces", "arguments": {}},
            },
        )
        assert after.status_code == 200
        assert _jsonrpc_response(after)["result"]["content"] == []

        denied = http.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "read_text_file",
                    "arguments": {"workspace": "project", "path": "secret.txt"},
                },
            },
        )
        assert denied.status_code == 200
        denied_payload = json.loads(_jsonrpc_response(denied)["result"]["content"][0]["text"])
        assert "error" in denied_payload

    registry.close()
