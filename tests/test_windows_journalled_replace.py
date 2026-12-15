from __future__ import annotations

import hashlib
import os
import sys

import pytest

from devbridge.create_journal import CreateFileIdentity
from devbridge.replace_journal import ReplaceState, ReplaceTransactionJournal
from devbridge.replace_recovery import RecoveryAction, classify_replace_recovery
from devbridge.windows_journalled_replace import WindowsJournalledReplaceAdapter
from devbridge.windows_native_fs_create import WindowsStagedFile
from devbridge.windows_native_fs_replace_spike import WindowsReplaceTarget
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain
from devbridge.windows_replace_recovery_observer import observe_replace_namespace

pytestmark = pytest.mark.skipif(
    sys.platform != "win32",
    reason="The journalled native replace adapter requires Windows local NTFS.",
)

TARGET = "settings.txt"
STAGE = ".__devbridge_replace_stage__" + "a" * 32
BACKUP = ".__devbridge_replace_backup__" + "b" * 32
OLD = b"original configuration\n"
NEW = "new configuration\nسلام".encode("utf-8")
OLD_HASH = hashlib.sha256(OLD).hexdigest()
NEW_HASH = hashlib.sha256(NEW).hexdigest()


def make_transaction(tmp_path, old_bytes=OLD, new_bytes=NEW):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / TARGET).write_bytes(old_bytes)
    journal = ReplaceTransactionJournal(tmp_path / "replace.sqlite3")
    with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as parent:
        with WindowsReplaceTarget.open_relative(parent, TARGET) as target:
            native_identity, old_size, links = target.inspect()
        assert links == 1 and old_size == len(old_bytes)
        original_identity = CreateFileIdentity(
            native_identity.volume_serial,
            native_identity.file_id.hex(),
        )
        record = journal.create(
            workspace="project",
            relative_path=TARGET,
            stage_name=STAGE,
            backup_name=BACKUP,
            parent_identity_chain=parent.identity_chain,
            original_identity=original_identity,
            expected_old_sha256=hashlib.sha256(old_bytes).hexdigest(),
            expected_old_size_bytes=len(old_bytes),
            expected_new_sha256=hashlib.sha256(new_bytes).hexdigest(),
            expected_new_size_bytes=len(new_bytes),
        )
    return root, journal, record, original_identity


def test_adapter_publishes_new_file_and_preserves_exact_original_backup(tmp_path):
    root, journal, record, original_identity = make_transaction(tmp_path)
    result = WindowsJournalledReplaceAdapter().replace(
        root,
        record.transaction_id,
        NEW,
        journal=journal,
    )
    final = journal.get(record.transaction_id)
    assert final.state is ReplaceState.PUBLISHED
    assert final.original_identity == original_identity
    assert final.backup_identity == original_identity
    assert final.stage_identity == result.identity
    assert result.backup_identity == original_identity
    assert (root / TARGET).read_bytes() == NEW
    assert (root / BACKUP).read_bytes() == OLD
    assert not (root / STAGE).exists()


def test_adapter_supports_original_files_larger_than_stage_limit(tmp_path):
    old = b"large original configuration\n" * 4000
    root, journal, record, original_identity = make_transaction(tmp_path, old_bytes=old)
    result = WindowsJournalledReplaceAdapter().replace(
        root,
        record.transaction_id,
        NEW,
        journal=journal,
    )
    assert journal.get(record.transaction_id).state is ReplaceState.PUBLISHED
    assert (root / TARGET).read_bytes() == NEW
    assert (root / BACKUP).read_bytes() == old
    assert result.backup_identity == original_identity


def test_adapter_rejects_identical_bytes_on_different_original_file_identity(tmp_path):
    root, journal, record, original_identity = make_transaction(tmp_path)
    replacement = root / "replacement.tmp"
    replacement.write_bytes(OLD)
    (root / TARGET).unlink()
    replacement.rename(root / TARGET)

    with pytest.raises(OSError, match="identity or content"):
        WindowsJournalledReplaceAdapter().replace(
            root,
            record.transaction_id,
            NEW,
            journal=journal,
        )
    assert journal.get(record.transaction_id).state is ReplaceState.PREPARING
    assert (root / TARGET).read_bytes() == OLD
    assert not (root / STAGE).exists()
    assert original_identity == record.original_identity


def test_adapter_never_overwrites_an_existing_backup_name(tmp_path):
    root, journal, record, _original_identity = make_transaction(tmp_path)
    unrelated = b"unrelated backup object"
    (root / BACKUP).write_bytes(unrelated)

    with pytest.raises(OSError):
        WindowsJournalledReplaceAdapter().replace(
            root,
            record.transaction_id,
            NEW,
            journal=journal,
        )

    assert journal.get(record.transaction_id).state is ReplaceState.BACKUP_PRESERVE_PENDING
    assert (root / TARGET).read_bytes() == OLD
    assert (root / BACKUP).read_bytes() == unrelated
    assert (root / STAGE).read_bytes() == NEW


def test_adapter_does_not_overwrite_target_created_during_publish_gap(tmp_path, monkeypatch):
    root, journal, record, original_identity = make_transaction(tmp_path)
    decoy = b"unrelated target created in the namespace gap"
    original_publish = WindowsStagedFile.publish_no_replace

    def create_decoy_then_publish(self, parent, target_name):
        (root / target_name).write_bytes(decoy)
        return original_publish(self, parent, target_name)

    monkeypatch.setattr(
        WindowsStagedFile,
        "publish_no_replace",
        create_decoy_then_publish,
    )

    with pytest.raises(OSError):
        WindowsJournalledReplaceAdapter().replace(
            root,
            record.transaction_id,
            NEW,
            journal=journal,
        )

    final = journal.get(record.transaction_id)
    assert final.state is ReplaceState.BACKUP_PRESERVED
    assert (root / TARGET).read_bytes() == decoy
    assert (root / BACKUP).read_bytes() == OLD
    assert (root / STAGE).read_bytes() == NEW
    assert final.backup_identity == original_identity


def test_adapter_crash_after_original_rename_is_classifiable_as_backup_preserve_pending(tmp_path, monkeypatch):
    root, journal, record, original_identity = make_transaction(tmp_path)
    original_mark = journal.mark_backup_preserved

    def fail_after_original_rename(*args, **kwargs):
        raise RuntimeError("simulated stop after backup rename")

    monkeypatch.setattr(journal, "mark_backup_preserved", fail_after_original_rename)
    with pytest.raises(RuntimeError, match="simulated stop"):
        WindowsJournalledReplaceAdapter().replace(
            root,
            record.transaction_id,
            NEW,
            journal=journal,
        )

    pending = journal.get(record.transaction_id)
    assert pending.state is ReplaceState.BACKUP_PRESERVE_PENDING
    with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as parent:
        with observe_replace_namespace(parent, pending) as snapshot:
            decision = classify_replace_recovery(
                pending,
                observed_parent_identity_chain=snapshot.parent_identity_chain,
                target=snapshot.target,
                stage=snapshot.stage,
                backup=snapshot.backup,
                observation_completeness=snapshot.completeness,
            )
    assert decision.action is RecoveryAction.MARK_BACKUP_PRESERVED
    assert not (root / TARGET).exists()
    assert (root / BACKUP).read_bytes() == OLD
    assert (root / STAGE).read_bytes() == NEW
    assert pending.original_identity == original_identity
