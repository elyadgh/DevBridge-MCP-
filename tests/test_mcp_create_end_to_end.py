from __future__ import annotations

import asyncio
import json
import sys

import pytest
from mcp import Client

from devbridge.approvals import ApprovalState
from devbridge.config import Settings, WorkspaceSetting
from devbridge.server import create_server_runtime


pytestmark = pytest.mark.skipif(
    sys.platform != "win32",
    reason="The real create-only MCP path requires the Windows native filesystem adapter.",
)


def _settings(workspace):
    return Settings(
        workspaces=(
            WorkspaceSetting(
                "project",
                str(workspace),
                True,
                ("directory.list", "file.read", "file.create"),
            ),
        )
    )


def _payload(result):
    assert result.is_error is False
    assert result.content
    return json.loads(result.content[0].text)


def test_mcp_create_round_trip_uses_approved_content_and_never_overwrites(
    monkeypatch,
    tmp_path,
):
    local_app_data = tmp_path / "LocalAppData"
    local_app_data.mkdir()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "nested").mkdir()
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))

    # Replace only the desktop decision transport. The real ApprovalStore,
    # application service, commit validation, journal and Windows adapter remain active.
    def trusted_test_approval(store, record, _presentation):
        return store.decide(record.request_id, approved=True)

    monkeypatch.setattr(
        "devbridge.approval_service.request_trusted_approval",
        trusted_test_approval,
    )
    runtime = create_server_runtime(_settings(workspace))

    async def exercise():
        async with Client(runtime.server, raise_exceptions=True) as client:
            tools = await client.list_tools()
            names = {tool.name for tool in tools.tools}
            assert {"prepare_create_file", "commit_create_file"} <= names

            prepared = _payload(
                await client.call_tool(
                    "prepare_create_file",
                    {
                        "workspace": "project",
                        "path": "nested/created.txt",
                        "content": "approved content\\nسلام",
                    },
                )
            )
            assert prepared["state"] == ApprovalState.APPROVED.value
            assert prepared["target"] == "project/nested/created.txt"

            committed = _payload(
                await client.call_tool(
                    "commit_create_file",
                    {"request_id": prepared["request_id"]},
                )
            )
            target = workspace / "nested" / "created.txt"
            assert target.read_bytes() == "approved content\\nسلام".encode("utf-8")
            assert committed["path"] == "nested/created.txt"
            assert committed["size_bytes"] == len(target.read_bytes())

            replay = _payload(
                await client.call_tool(
                    "commit_create_file",
                    {"request_id": prepared["request_id"]},
                )
            )
            assert replay["error"] == "approval_invalid"
            assert target.read_bytes() == "approved content\\nسلام".encode("utf-8")

            collision = _payload(
                await client.call_tool(
                    "prepare_create_file",
                    {
                        "workspace": "project",
                        "path": "nested/created.txt",
                        "content": "must not overwrite",
                    },
                )
            )
            assert "error" in collision
            assert target.read_bytes() == "approved content\\nسلام".encode("utf-8")

    try:
        asyncio.run(exercise())
    finally:
        runtime.close()


def test_mcp_rejected_create_never_starts_a_filesystem_transaction(
    monkeypatch,
    tmp_path,
):
    local_app_data = tmp_path / "LocalAppData"
    local_app_data.mkdir()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))

    def trusted_test_rejection(store, record, _presentation):
        return store.decide(record.request_id, approved=False)

    monkeypatch.setattr(
        "devbridge.approval_service.request_trusted_approval",
        trusted_test_rejection,
    )
    runtime = create_server_runtime(_settings(workspace))

    async def exercise():
        async with Client(runtime.server, raise_exceptions=True) as client:
            prepared = _payload(
                await client.call_tool(
                    "prepare_create_file",
                    {
                        "workspace": "project",
                        "path": "rejected.txt",
                        "content": "not written",
                    },
                )
            )
            assert prepared["state"] == ApprovalState.REJECTED.value

            result = _payload(
                await client.call_tool(
                    "commit_create_file",
                    {"request_id": prepared["request_id"]},
                )
            )
            assert result["error"] == "approval_invalid"
            assert not (workspace / "rejected.txt").exists()
            assert runtime.journal is not None
            assert runtime.journal.list_recovery_candidates() == ()

    try:
        asyncio.run(exercise())
    finally:
        runtime.close()
