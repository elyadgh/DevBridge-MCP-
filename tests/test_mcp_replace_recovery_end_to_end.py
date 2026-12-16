from __future__ import annotations

import asyncio
import hashlib
import json
import sys

import pytest
from mcp import Client

from devbridge.approvals import ApprovalState
from devbridge.config import Settings, WorkspaceSetting
from devbridge.create_journal import CreateFileIdentity
from devbridge.replace_journal import ReplaceState
from devbridge.server import create_server_runtime
from devbridge.windows_native_fs_create import WindowsStagedFile
from devbridge.windows_native_fs_replace_spike import WindowsReplaceTarget
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain

pytestmark = pytest.mark.skipif(
    sys.platform != "win32",
    reason="The end-to-end replace/recovery MCP flow requires Windows native HANDLE operations.",
)

TARGET = "settings.txt"
STAGE = ".__devbridge_replace_stage__" + "a" * 32
BACKUP = ".__devbridge_replace_backup__" + "b" * 32
OLD = b"original settings\n"
NEW_TEXT = "approved replacement\nسلام"
NEW = NEW_TEXT.encode("utf-8")


def _settings(workspace):
    return Settings(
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


def _payload(result):
    assert result.is_error is False
    if result.content:
        return json.loads(result.content[0].text)
    assert result.structured_content is not None
    return result.structured_content["result"]


def _auto_approve(store, record, _presentation):
    return store.decide(record.request_id, approved=True)


def test_mcp_replace_round_trip_uses_approved_content_and_retains_backup(
    monkeypatch,
    tmp_path,
):
    local_app_data = tmp_path / "LocalAppData"
    local_app_data.mkdir()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    target = workspace / TARGET
    target.write_bytes(OLD)
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))
    monkeypatch.setattr("devbridge.approval_service.request_trusted_approval", _auto_approve)

    runtime = create_server_runtime(_settings(workspace))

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

            prepared = _payload(
                await client.call_tool(
                    "prepare_replace_file",
                    {
                        "workspace": "project",
                        "path": TARGET,
                        "content": NEW_TEXT,
                    },
                )
            )
            assert prepared["state"] == ApprovalState.APPROVED.value
            assert prepared["target"] == f"project/{TARGET}"
            assert "-original settings" in prepared["preview"]
            assert "+approved replacement" in prepared["preview"]

            committed = _payload(
                await client.call_tool(
                    "commit_replace_file",
                    {"request_id": prepared["request_id"]},
                )
            )
            assert target.read_bytes() == NEW
            assert committed["backup_retained"] is True
            assert (workspace / committed["backup_path"]).read_bytes() == OLD
            assert committed["sha256"]
            assert runtime.replace_journal is not None
            final = runtime.replace_journal.get(committed["transaction_id"])
            assert final.state is ReplaceState.PUBLISHED

            replay = _payload(
                await client.call_tool(
                    "commit_replace_file",
                    {"request_id": prepared["request_id"]},
                )
            )
            assert replay["error"] == "approval_invalid"
            assert target.read_bytes() == NEW

            candidates = _payload(
                await client.call_tool(
                    "list_replace_recovery_candidates",
                    {"workspace": "project"},
                )
            )
            assert candidates == {"candidates": []}

    try:
        asyncio.run(exercise())
    finally:
        runtime.close()


def _create_interrupted_backup_transaction(runtime, workspace):
    assert runtime.replace_journal is not None
    with WindowsDirectoryChain.open_workspace_root(
        workspace,
        deny_delete_share=True,
    ) as parent:
        with WindowsReplaceTarget.open_relative(parent, TARGET) as original:
            native_identity, old_size, links = original.inspect()
        assert links == 1 and old_size == len(OLD)
        original_identity = CreateFileIdentity(
            native_identity.volume_serial,
            native_identity.file_id.hex(),
        )
        record = runtime.replace_journal.create(
            workspace="project",
            relative_path=TARGET,
            stage_name=STAGE,
            backup_name=BACKUP,
            parent_identity_chain=parent.identity_chain,
            original_identity=original_identity,
            expected_old_sha256=hashlib.sha256(OLD).hexdigest(),
            expected_old_size_bytes=len(OLD),
            expected_new_sha256=hashlib.sha256(NEW).hexdigest(),
            expected_new_size_bytes=len(NEW),
        )
        with WindowsStagedFile.create_relative(parent, STAGE) as staged:
            staged.write_all(NEW)
            staged.flush()
            stage_native_identity, stage_size, stage_links = staged.inspect()
        assert stage_size == len(NEW) and stage_links == 1
        stage_identity = CreateFileIdentity(
            stage_native_identity.volume_serial,
            stage_native_identity.file_id.hex(),
        )
        record = runtime.replace_journal.mark_stage_created(
            record.transaction_id,
            stage_identity=stage_identity,
        )
        record = runtime.replace_journal.mark_ready(
            record.transaction_id,
            stage_identity=stage_identity,
            observed_sha256=hashlib.sha256(NEW).hexdigest(),
            observed_size_bytes=len(NEW),
        )
        record = runtime.replace_journal.mark_backup_preserve_pending(
            record.transaction_id,
            stage_identity=stage_identity,
        )
        with WindowsReplaceTarget.open_relative(parent, TARGET) as original:
            original.rename_no_replace(parent, BACKUP)
        return record.transaction_id


def test_mcp_recovery_is_explicit_one_action_per_approval_and_never_runs_at_startup(
    monkeypatch,
    tmp_path,
):
    local_app_data = tmp_path / "LocalAppData"
    local_app_data.mkdir()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / TARGET).write_bytes(OLD)
    monkeypatch.setenv("LOCALAPPDATA", str(local_app_data))
    monkeypatch.setattr("devbridge.approval_service.request_trusted_approval", _auto_approve)

    first_runtime = create_server_runtime(_settings(workspace))
    transaction_id = _create_interrupted_backup_transaction(first_runtime, workspace)
    first_runtime.close()

    # Reopening the server must not replay or mutate an unfinished transaction.
    runtime = create_server_runtime(_settings(workspace))
    try:
        assert not (workspace / TARGET).exists()
        assert (workspace / BACKUP).read_bytes() == OLD
        assert (workspace / STAGE).read_bytes() == NEW

        async def exercise():
            async with Client(runtime.server, raise_exceptions=True) as client:
                candidates = _payload(
                    await client.call_tool(
                        "list_replace_recovery_candidates",
                        {"workspace": "project"},
                    )
                )
                assert len(candidates["candidates"]) == 1
                assert candidates["candidates"][0]["transaction_id"] == transaction_id
                assert candidates["candidates"][0]["state"] == ReplaceState.BACKUP_PRESERVE_PENDING.value

                # Step 1: reconcile the already-completed original-to-backup rename.
                prepared = _payload(
                    await client.call_tool(
                        "prepare_file_recovery",
                        {"transaction_id": transaction_id},
                    )
                )
                assert prepared["action"] == "mark_backup_preserved"
                assert prepared["state"] == ApprovalState.APPROVED.value
                result = _payload(
                    await client.call_tool(
                        "commit_file_recovery",
                        {"request_id": prepared["request_id"]},
                    )
                )
                assert result["resulting_state"] == ReplaceState.BACKUP_PRESERVED.value
                assert (workspace / BACKUP).read_bytes() == OLD
                assert (workspace / STAGE).read_bytes() == NEW
                assert not (workspace / TARGET).exists()

                # Step 2: remove only the exact stage file, with a new approval.
                prepared = _payload(
                    await client.call_tool(
                        "prepare_file_recovery",
                        {"transaction_id": transaction_id},
                    )
                )
                assert prepared["action"] == "remove_exact_stage"
                assert prepared["state"] == ApprovalState.APPROVED.value
                result = _payload(
                    await client.call_tool(
                        "commit_file_recovery",
                        {"request_id": prepared["request_id"]},
                    )
                )
                assert result["resulting_state"] == ReplaceState.STAGE_CLEANUP_PENDING.value
                assert not (workspace / STAGE).exists()
                assert (workspace / BACKUP).read_bytes() == OLD

                # Step 3: restore the exact original backup to an absent target.
                prepared = _payload(
                    await client.call_tool(
                        "prepare_file_recovery",
                        {"transaction_id": transaction_id},
                    )
                )
                assert prepared["action"] == "restore_original_backup"
                assert prepared["state"] == ApprovalState.APPROVED.value
                result = _payload(
                    await client.call_tool(
                        "commit_file_recovery",
                        {"request_id": prepared["request_id"]},
                    )
                )
                assert result["resulting_state"] == ReplaceState.RESTORED.value
                assert (workspace / TARGET).read_bytes() == OLD
                assert not (workspace / BACKUP).exists()
                assert not (workspace / STAGE).exists()

                candidates = _payload(
                    await client.call_tool(
                        "list_replace_recovery_candidates",
                        {"workspace": "project"},
                    )
                )
                assert candidates == {"candidates": []}

        asyncio.run(exercise())
    finally:
        runtime.close()
