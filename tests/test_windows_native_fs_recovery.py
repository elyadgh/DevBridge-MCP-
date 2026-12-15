from __future__ import annotations

import hashlib
import os
import secrets
import sys

import pytest

from devbridge.create_journal import (
    CreateFileIdentity,
    CreateTransactionJournal,
    CreateTransactionState,
)
from devbridge.create_recovery import RecoveryAction
from devbridge.windows_native_fs_create import WindowsRecoveryFile, WindowsStagedFile
from devbridge.windows_native_fs_recovery import WindowsCreateRecoveryExecutor
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain
from devbridge.windows_native_api import WindowsNativeFilesystemError

pytestmark = pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows native recovery executor integration test.",
)

CONTENT = "recovery content سلام".encode("utf-8")
DIGEST = hashlib.sha256(CONTENT).hexdigest()


def _stage_name() -> str:
    return ".__devbridge_stage__" + secrets.token_hex(16)


def _prepare_transaction(tmp_path, *, ready=False):
    root = tmp_path / "workspace"
    root.mkdir()
    database = tmp_path / "state" / "create.sqlite3"
    journal = CreateTransactionJournal(database)
    stage_name = _stage_name()

    with WindowsDirectoryChain.open_workspace_root(
        root,
        deny_delete_share=True,
    ) as parent:
        record = journal.create(
            workspace="project",
            relative_path="created.txt",
            stage_name=stage_name,
            parent_identity_chain=parent.identity_chain,
            expected_sha256=DIGEST,
            expected_size_bytes=len(CONTENT),
        )
        staged = WindowsStagedFile.create_relative(parent, stage_name)
        staged.write_all(CONTENT)
        staged.flush()
        native_identity, size, links = staged.inspect()
        assert size == len(CONTENT)
        assert links == 1
        identity = CreateFileIdentity(
            native_identity.volume_serial,
            native_identity.file_id.hex(),
        )
        record = journal.mark_stage_created(
            record.transaction_id,
            stage_identity=identity,
        )
        if ready:
            record = journal.mark_ready(
                record.transaction_id,
                stage_identity=identity,
                observed_sha256=DIGEST,
                observed_size_bytes=len(CONTENT),
            )
        staged.close()

    return root, journal, record, stage_name, identity


def test_recovers_staged_transaction_by_deleting_exact_stage_handle(tmp_path):
    root, journal, record, stage_name, identity = _prepare_transaction(tmp_path)

    result = WindowsCreateRecoveryExecutor().recover(
        journal,
        record.transaction_id,
        workspace_root=root,
    )

    assert result.action is RecoveryAction.REMOVE_EXACT_STAGE
    assert result.resulting_state is CreateTransactionState.ABORTED
    assert not (root / stage_name).exists()
    assert not (root / "created.txt").exists()
    assert journal.get(record.transaction_id).state is CreateTransactionState.ABORTED


def test_recovery_preserves_unrelated_existing_target(tmp_path):
    root, journal, record, stage_name, identity = _prepare_transaction(tmp_path)
    target = root / "created.txt"
    target.write_bytes(b"someone else's file")

    result = WindowsCreateRecoveryExecutor().recover(
        journal,
        record.transaction_id,
        workspace_root=root,
    )

    assert result.resulting_state is CreateTransactionState.ABORTED
    assert target.read_bytes() == b"someone else's file"
    assert not (root / stage_name).exists()


def test_replaced_stage_name_with_different_file_id_is_never_deleted(tmp_path):
    root, journal, record, stage_name, original_identity = _prepare_transaction(tmp_path)

    with WindowsDirectoryChain.open_workspace_root(
        root,
        deny_delete_share=True,
    ) as parent:
        original = WindowsStagedFile.create_relative(parent, stage_name)
        original.mark_delete()
        original.close()

        replacement = WindowsStagedFile.create_relative(parent, stage_name)
        replacement.write_all(b"replacement object")
        replacement.flush()
        replacement_native, _, _ = replacement.inspect()
        replacement_identity = CreateFileIdentity(
            replacement_native.volume_serial,
            replacement_native.file_id.hex(),
        )
        replacement.close()

    assert replacement_identity != original_identity

    result = WindowsCreateRecoveryExecutor().recover(
        journal,
        record.transaction_id,
        workspace_root=root,
    )

    assert result.action is RecoveryAction.MANUAL_REVIEW
    assert result.resulting_state is CreateTransactionState.RECOVERY_REQUIRED
    assert (root / stage_name).read_bytes() == b"replacement object"


def test_ready_transaction_with_exact_target_and_digest_is_marked_published(tmp_path):
    root, journal, record, stage_name, identity = _prepare_transaction(tmp_path, ready=True)

    with WindowsDirectoryChain.open_workspace_root(
        root,
        deny_delete_share=True,
    ) as parent:
        # Open the existing stage through a handle-relative OPEN, then publish the
        # exact object with a no-replace rename. No content is rewritten.
        stage = WindowsRecoveryFile.open_relative(parent, stage_name)
        assert stage is not None
        native_identity, size, digest = stage.read_digest()
        assert CreateFileIdentity(native_identity.volume_serial, native_identity.file_id.hex()) == identity
        assert size == len(CONTENT)
        assert digest == DIGEST
        stage.close()

        # Obtain the create adapter's staging wrapper only through an exact open
        # helper dedicated to this test is intentionally avoided; the test uses
        # a native relative rename API via the same established staged-file class.
        reopened = _open_existing_staged_for_publish(parent, stage_name)
        reopened.publish_no_replace(parent, "created.txt")
        reopened.close()

    result = WindowsCreateRecoveryExecutor().recover(
        journal,
        record.transaction_id,
        workspace_root=root,
    )

    assert result.action is RecoveryAction.MARK_PUBLISHED
    assert result.resulting_state is CreateTransactionState.PUBLISHED
    assert (root / "created.txt").read_bytes() == CONTENT
    assert journal.get(record.transaction_id).state is CreateTransactionState.PUBLISHED


def test_ready_target_with_changed_content_is_quarantined(tmp_path):
    root, journal, record, stage_name, identity = _prepare_transaction(tmp_path, ready=True)

    with WindowsDirectoryChain.open_workspace_root(
        root,
        deny_delete_share=True,
    ) as parent:
        stage = _open_existing_staged_for_publish(parent, stage_name)
        stage.publish_no_replace(parent, "created.txt")
        stage.close()

    (root / "created.txt").write_bytes(b"changed after READY")

    result = WindowsCreateRecoveryExecutor().recover(
        journal,
        record.transaction_id,
        workspace_root=root,
    )

    assert result.action is RecoveryAction.MANUAL_REVIEW
    assert result.resulting_state is CreateTransactionState.RECOVERY_REQUIRED
    assert (root / "created.txt").read_bytes() == b"changed after READY"


def test_changed_parent_identity_chain_is_quarantined_without_mutation(tmp_path):
    root, journal, record, stage_name, identity = _prepare_transaction(tmp_path)
    other_root = tmp_path / "other-workspace"
    other_root.mkdir()
    (other_root / stage_name).write_bytes(CONTENT)

    result = WindowsCreateRecoveryExecutor().recover(
        journal,
        record.transaction_id,
        workspace_root=other_root,
    )

    assert result.action is RecoveryAction.MANUAL_REVIEW
    assert result.resulting_state is CreateTransactionState.RECOVERY_REQUIRED
    assert (root / stage_name).exists()
    assert (other_root / stage_name).read_bytes() == CONTENT


def test_incomplete_or_access_denied_lookup_never_means_absent(tmp_path, monkeypatch):
    root, journal, record, stage_name, identity = _prepare_transaction(tmp_path)

    def deny(*args, **kwargs):
        raise PermissionError("injected access denied")

    monkeypatch.setattr(WindowsRecoveryFile, "open_relative", deny)
    result = WindowsCreateRecoveryExecutor().recover(
        journal,
        record.transaction_id,
        workspace_root=root,
    )

    assert result.action is RecoveryAction.MANUAL_REVIEW
    assert result.resulting_state is CreateTransactionState.RECOVERY_REQUIRED
    assert (root / stage_name).exists()


def test_exact_delete_failure_is_quarantined(tmp_path, monkeypatch):
    root, journal, record, stage_name, identity = _prepare_transaction(tmp_path)

    def fail_delete(self, expected_identity):
        raise OSError("injected disposition failure")

    monkeypatch.setattr(WindowsRecoveryFile, "mark_delete", fail_delete)
    result = WindowsCreateRecoveryExecutor().recover(
        journal,
        record.transaction_id,
        workspace_root=root,
    )

    assert result.action is RecoveryAction.MANUAL_REVIEW
    assert result.resulting_state is CreateTransactionState.RECOVERY_REQUIRED
    assert (root / stage_name).exists()


def _open_existing_staged_for_publish(parent, stage_name):
    """Open a stage for the test's one-time publication without creating/truncating."""
    import ctypes

    from devbridge.windows_native_api import (
        FILE_OPEN,
        FILE_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES,
        FILE_READ_DATA,
        FILE_SHARE_READ,
        FILE_SHARE_WRITE,
        FILE_SHARE_DELETE,
        FILE_SYNCHRONOUS_IO_NONALERT,
        SYNCHRONIZE,
        IoStatusBlock,
        ObjectAttributes,
        UnicodeString,
        windows_api,
    )
    from devbridge.windows_native_fs_create import WindowsStagedFile

    name_buffer = ctypes.create_unicode_buffer(stage_name)
    encoded = stage_name.encode("utf-16-le")
    name = UnicodeString(len(encoded), len(encoded) + 2, ctypes.cast(name_buffer, ctypes.c_void_p).value)
    attributes = ObjectAttributes(
        ctypes.sizeof(ObjectAttributes),
        parent._handles[-1]._handle,
        ctypes.pointer(name),
        0x40,
        None,
        None,
    )
    _, ntdll = windows_api()
    io_status = IoStatusBlock()
    handle = ctypes.c_void_p()
    status = ntdll.NtCreateFile(
        ctypes.byref(handle),
        FILE_READ_ATTRIBUTES | FILE_READ_DATA | SYNCHRONIZE | 0x00010000,
        ctypes.byref(attributes),
        ctypes.byref(io_status),
        None,
        0,
        FILE_SHARE_READ,
        FILE_OPEN,
        FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | 0x40,
        None,
        0,
    )
    if status < 0 or not handle.value:
        raise WindowsNativeFilesystemError(
            f"Test stage reopen failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
        )
    return WindowsStagedFile(int(handle.value))


def test_hardlink_alias_prevents_stage_cleanup(tmp_path):
    root, journal, record, stage_name, identity = _prepare_transaction(tmp_path)
    try:
        os.link(root / stage_name, root / "created.txt")
    except OSError as exc:
        pytest.skip(f"Hard-link creation is unavailable on this NTFS runner: {exc}")

    result = WindowsCreateRecoveryExecutor().recover(
        journal,
        record.transaction_id,
        workspace_root=root,
    )

    assert result.action is RecoveryAction.MANUAL_REVIEW
    assert result.resulting_state is CreateTransactionState.RECOVERY_REQUIRED
    assert (root / stage_name).exists()
    assert (root / "created.txt").exists()
    assert os.stat(root / stage_name).st_ino == os.stat(root / "created.txt").st_ino


def test_published_transaction_is_kept_without_rewriting_target(tmp_path):
    root, journal, record, stage_name, identity = _prepare_transaction(tmp_path, ready=True)

    with WindowsDirectoryChain.open_workspace_root(
        root,
        deny_delete_share=True,
    ) as parent:
        stage = _open_existing_staged_for_publish(parent, stage_name)
        stage.publish_no_replace(parent, "created.txt")
        stage.close()

    journal.mark_published(record.transaction_id, published_identity=identity)
    target = root / "created.txt"
    target.write_bytes(b"legitimate later edit")

    result = WindowsCreateRecoveryExecutor().recover(
        journal,
        record.transaction_id,
        workspace_root=root,
    )

    assert result.action is RecoveryAction.KEEP_PUBLISHED
    assert result.resulting_state is CreateTransactionState.PUBLISHED
    assert target.read_bytes() == b"legitimate later edit"


def test_ready_stage_with_exact_identity_but_changed_content_is_not_deleted(tmp_path):
    root, journal, record, stage_name, identity = _prepare_transaction(tmp_path, ready=True)
    (root / stage_name).write_bytes(b"modified after READY")

    result = WindowsCreateRecoveryExecutor().recover(
        journal, record.transaction_id, workspace_root=root
    )

    assert result.action is RecoveryAction.MANUAL_REVIEW
    assert result.resulting_state is CreateTransactionState.RECOVERY_REQUIRED
    assert (root / stage_name).read_bytes() == b"modified after READY"


def test_ready_exact_stage_is_cleaned_only_after_digest_revalidation(tmp_path):
    root, journal, record, stage_name, identity = _prepare_transaction(tmp_path, ready=True)

    result = WindowsCreateRecoveryExecutor().recover(
        journal, record.transaction_id, workspace_root=root
    )

    assert result.action is RecoveryAction.REMOVE_EXACT_STAGE
    assert result.resulting_state is CreateTransactionState.ABORTED
    assert not (root / stage_name).exists()
