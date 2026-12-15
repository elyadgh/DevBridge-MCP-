from __future__ import annotations

import os
from pathlib import Path
import sys

import pytest

from devbridge.approvals import ApprovalStore, ApprovalStoreError
from devbridge.create_journal import (
    CreateJournalError,
    CreateTransactionJournal,
)
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain
from devbridge.windows_private_state import (
    WindowsPrivateStateDirectory,
    WindowsPrivateStateDirectoryError,
)


pytestmark = pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows private-state ACL integration test.",
)


def _create_journal(state: WindowsPrivateStateDirectory, workspace: Path):
    workspace.mkdir()
    journal = CreateTransactionJournal.from_private_state_directory(state)
    with WindowsDirectoryChain.open_workspace_root(workspace) as parent:
        record = journal.create(
            workspace="project",
            relative_path="created.txt",
            stage_name=".__devbridge_stage__" + "a" * 32,
            parent_identity_chain=parent.identity_chain,
            expected_sha256="b" * 64,
            expected_size_bytes=12,
        )
    return journal, record


def test_creates_protected_user_and_system_state_directory_and_inherited_database_acl(
    tmp_path: Path,
):
    with WindowsPrivateStateDirectory.open_under(tmp_path) as state:
        journal, record = _create_journal(state, tmp_path / "workspace")

        assert state.path == tmp_path / "DevBridgeMCP"
        assert state.path.is_dir()
        assert record.workspace == "project"
        state.verify_child_file("create.sqlite3")
        journal.close()


def test_existing_directory_with_inherited_broad_acl_fails_closed_without_repair(
    tmp_path: Path,
):
    unsafe = tmp_path / "DevBridgeMCP"
    unsafe.mkdir()

    with pytest.raises(WindowsPrivateStateDirectoryError):
        WindowsPrivateStateDirectory.open_under(tmp_path)

    assert unsafe.is_dir()


def test_private_directory_handle_prevents_directory_rename_while_guarded(
    tmp_path: Path,
):
    with WindowsPrivateStateDirectory.open_under(tmp_path) as state:
        destination = tmp_path / "DevBridgeMCP-renamed"
        with pytest.raises(OSError):
            os.rename(state.path, destination)
        assert state.path.is_dir()
        assert not destination.exists()


def test_database_name_must_be_a_single_safe_component(tmp_path: Path):
    with WindowsPrivateStateDirectory.open_under(tmp_path) as state:
        with pytest.raises(ValueError):
            state.path_for("../outside.sqlite3")
        with pytest.raises(ValueError):
            state.path_for("nested\\journal.sqlite3")


def test_journal_keeps_state_directory_guard_and_fails_after_close(tmp_path: Path):
    state = WindowsPrivateStateDirectory.open_under(tmp_path)
    workspace = tmp_path / "workspace"
    journal, record = _create_journal(state, workspace)

    assert journal.get(record.transaction_id).transaction_id == record.transaction_id
    journal.close()
    assert state.closed
    with pytest.raises(CreateJournalError, match="guard is closed"):
        journal.get(record.transaction_id)


def test_approval_store_uses_private_state_guard_and_fails_after_close(tmp_path: Path):
    state = WindowsPrivateStateDirectory.open_under(tmp_path)
    store = ApprovalStore.from_private_state_directory(state)
    record = store.create_request(
        client_id="local-stdio-host",
        session_id="session-test",
        workspace="project",
        operation="file.create",
        arguments={"path": "new.txt"},
        resource_fingerprint="a" * 64,
    )

    state.verify_child_file("approvals.sqlite3")
    store.close()
    assert state.closed
    with pytest.raises(ApprovalStoreError, match="guard is closed"):
        store.get_request(record.request_id)
