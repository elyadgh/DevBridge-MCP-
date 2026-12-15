from __future__ import annotations

import hashlib
import os
import sys

import pytest

from devbridge.create_journal import CreateFileIdentity
from devbridge.replace_journal import ReplaceState, ReplaceTransactionJournal
from devbridge.replace_recovery import RecoveryAction, classify_replace_recovery
from devbridge.windows_native_fs_create import WindowsStagedFile
from devbridge.windows_native_fs_replace_spike import WindowsReplaceTarget
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain
from devbridge.windows_replace_recovery_observer import (
    ObservationCompleteness,
    observe_replace_namespace,
)

pytestmark = pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows handle-relative recovery observation requires Windows local NTFS.",
)

TARGET = "settings.txt"
STAGE = ".__devbridge_replace_stage__" + "a" * 32
BACKUP = ".__devbridge_replace_backup__" + "b" * 32
OLD = b"original settings\n"
NEW = "replacement settings\nسلام".encode("utf-8")
OLD_HASH = hashlib.sha256(OLD).hexdigest()
NEW_HASH = hashlib.sha256(NEW).hexdigest()


def make_journal_record(tmp_path, parent, target_identity):
    journal = ReplaceTransactionJournal(tmp_path / "replace.sqlite3")
    record = journal.create(
        workspace="project",
        relative_path=TARGET,
        stage_name=STAGE,
        backup_name=BACKUP,
        parent_identity_chain=parent.identity_chain,
        original_identity=target_identity,
        expected_old_sha256=OLD_HASH,
        expected_old_size_bytes=len(OLD),
        expected_new_sha256=NEW_HASH,
        expected_new_size_bytes=len(NEW),
    )
    return journal, record


def create_stage(parent, journal, record):
    with WindowsStagedFile.create_relative(parent, STAGE) as staged:
        staged.write_all(NEW)
        staged.flush()
        native_identity, size, links = staged.inspect()
        assert size == len(NEW)
        assert links == 1
    identity = CreateFileIdentity(native_identity.volume_serial, native_identity.file_id.hex())
    record = journal.mark_stage_created(record.transaction_id, stage_identity=identity)
    record = journal.mark_ready(
        record.transaction_id,
        stage_identity=identity,
        observed_sha256=NEW_HASH,
        observed_size_bytes=len(NEW),
    )
    return record, identity


def preserve_original(parent, journal, record, original_identity):
    with WindowsReplaceTarget.open_relative(parent, TARGET) as original:
        original.rename_no_replace(parent, BACKUP)
    return journal.mark_backup_preserved(
        record.transaction_id,
        backup_identity=original_identity,
        observed_old_sha256=OLD_HASH,
        observed_old_size_bytes=len(OLD),
        target_absence_confirmed=True,
    )


def test_observer_reads_exact_target_and_confirms_missing_stage_and_backup(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / TARGET
    target.write_bytes(OLD)

    with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as parent:
        with WindowsReplaceTarget.open_relative(parent, TARGET) as opened:
            native_identity, _, _ = opened.inspect()
        identity = CreateFileIdentity(native_identity.volume_serial, native_identity.file_id.hex())
        _journal, record = make_journal_record(tmp_path, parent, identity)

        with observe_replace_namespace(parent, record) as snapshot:
            assert snapshot.completeness is ObservationCompleteness.COMPLETE
            assert snapshot.error is None
            assert snapshot.target.identity == identity
            assert snapshot.target.content_sha256 == OLD_HASH
            assert snapshot.target.content_size_bytes == len(OLD)
            assert snapshot.stage is None
            assert snapshot.backup is None
            decision = classify_replace_recovery(
                record,
                observed_parent_identity_chain=snapshot.parent_identity_chain,
                target=snapshot.target,
                stage=snapshot.stage,
                backup=snapshot.backup,
                observation_completeness=snapshot.completeness,
            )
            assert decision.action is RecoveryAction.ABORT_NO_STAGE


def test_observer_pins_stage_and_original_for_ready_cleanup_classification(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / TARGET).write_bytes(OLD)

    with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as parent:
        with WindowsReplaceTarget.open_relative(parent, TARGET) as opened:
            native_identity, _, _ = opened.inspect()
        original_identity = CreateFileIdentity(native_identity.volume_serial, native_identity.file_id.hex())
        journal, record = make_journal_record(tmp_path, parent, original_identity)
        record, _stage_identity = create_stage(parent, journal, record)

        with observe_replace_namespace(parent, record) as snapshot:
            assert snapshot.completeness is ObservationCompleteness.COMPLETE
            assert snapshot.target.identity == original_identity
            assert snapshot.stage.content_sha256 == NEW_HASH
            assert snapshot.backup is None
            decision = classify_replace_recovery(
                record,
                observed_parent_identity_chain=snapshot.parent_identity_chain,
                target=snapshot.target,
                stage=snapshot.stage,
                backup=snapshot.backup,
                observation_completeness=snapshot.completeness,
            )
            assert decision.action is RecoveryAction.REMOVE_EXACT_STAGE


def test_observer_confirms_backup_gap_and_recommends_only_explicit_restore(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / TARGET).write_bytes(OLD)

    with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as parent:
        with WindowsReplaceTarget.open_relative(parent, TARGET) as opened:
            native_identity, _, _ = opened.inspect()
        original_identity = CreateFileIdentity(native_identity.volume_serial, native_identity.file_id.hex())
        journal, record = make_journal_record(tmp_path, parent, original_identity)
        record, _stage_identity = create_stage(parent, journal, record)
        record = preserve_original(parent, journal, record, original_identity)

        with observe_replace_namespace(parent, record) as snapshot:
            assert snapshot.completeness is ObservationCompleteness.COMPLETE
            assert snapshot.target is None
            assert snapshot.stage.content_sha256 == NEW_HASH
            assert snapshot.backup.identity == original_identity
            assert snapshot.backup.content_sha256 == OLD_HASH
            decision = classify_replace_recovery(
                record,
                observed_parent_identity_chain=snapshot.parent_identity_chain,
                target=snapshot.target,
                stage=snapshot.stage,
                backup=snapshot.backup,
                observation_completeness=snapshot.completeness,
            )
            assert decision.action is RecoveryAction.RESTORE_ORIGINAL_BACKUP


def test_observer_reconciles_published_target_without_renaming_or_deleting(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / TARGET).write_bytes(OLD)

    with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as parent:
        with WindowsReplaceTarget.open_relative(parent, TARGET) as opened:
            native_identity, _, _ = opened.inspect()
        original_identity = CreateFileIdentity(native_identity.volume_serial, native_identity.file_id.hex())
        journal, record = make_journal_record(tmp_path, parent, original_identity)
        record, stage_identity = create_stage(parent, journal, record)
        record = preserve_original(parent, journal, record, original_identity)

        with WindowsReplaceTarget.open_relative(parent, STAGE) as staged:
            staged.rename_no_replace(parent, TARGET)
        record = journal.mark_published(
            record.transaction_id,
            published_identity=stage_identity,
            observed_sha256=NEW_HASH,
            observed_size_bytes=len(NEW),
        )

        with observe_replace_namespace(parent, record) as snapshot:
            assert snapshot.completeness is ObservationCompleteness.COMPLETE
            assert snapshot.target.identity == stage_identity
            assert snapshot.target.content_sha256 == NEW_HASH
            assert snapshot.stage is None
            assert snapshot.backup.identity == original_identity
            decision = classify_replace_recovery(
                record,
                observed_parent_identity_chain=snapshot.parent_identity_chain,
                target=snapshot.target,
                stage=snapshot.stage,
                backup=snapshot.backup,
                observation_completeness=snapshot.completeness,
            )
            assert decision.action is RecoveryAction.KEEP_PUBLISHED


def test_observer_marks_newly_appeared_stage_name_incomplete(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / TARGET).write_bytes(OLD)

    from devbridge import windows_replace_recovery_observer as observer_module

    with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as parent:
        with WindowsReplaceTarget.open_relative(parent, TARGET) as opened:
            native_identity, _, _ = opened.inspect()
        identity = CreateFileIdentity(native_identity.volume_serial, native_identity.file_id.hex())
        _journal, record = make_journal_record(tmp_path, parent, identity)
        original_open = observer_module._open_relative_optional
        injected = False

        def create_stage_after_first_absence(parent_arg, component, *, access, share):
            nonlocal injected
            result = original_open(parent_arg, component, access=access, share=share)
            if component == STAGE and result[0] is None and not injected:
                injected = True
                (root / STAGE).write_bytes(NEW)
            return result

        monkeypatch.setattr(observer_module, "_open_relative_optional", create_stage_after_first_absence)
        with observe_replace_namespace(parent, record) as snapshot:
            assert snapshot.completeness is ObservationCompleteness.INCOMPLETE
            assert "absence changed" in snapshot.error


def test_observer_rejects_hard_linked_target_as_unsafe_observation(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    target = root / TARGET
    target.write_bytes(OLD)
    alias = root / "alias.txt"
    try:
        os.link(target, alias)
    except OSError as exc:
        pytest.skip(f"Hard-link creation unavailable on this Windows runner: {exc}")

    with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as parent:
        from devbridge.windows_native_api import FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, SYNCHRONIZE, file_identity, windows_api
        from devbridge.windows_replace_recovery_observer import _open_relative_optional

        handle, status = _open_relative_optional(
            parent,
            TARGET,
            access=FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            share=FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        )
        assert handle is not None
        try:
            native_identity = file_identity(handle)
        finally:
            kernel32, _ = windows_api()
            kernel32.CloseHandle(handle)
        identity = CreateFileIdentity(native_identity.volume_serial, native_identity.file_id.hex())
        _journal, record = make_journal_record(tmp_path, parent, identity)

        with observe_replace_namespace(parent, record) as snapshot:
            assert snapshot.completeness is ObservationCompleteness.COMPLETE
            assert snapshot.target.link_count == 2
            decision = classify_replace_recovery(
                record,
                observed_parent_identity_chain=snapshot.parent_identity_chain,
                target=snapshot.target,
                stage=snapshot.stage,
                backup=snapshot.backup,
                observation_completeness=snapshot.completeness,
            )
            assert decision.action is RecoveryAction.MANUAL_REVIEW
