from __future__ import annotations

import hashlib
import sys

import pytest

from devbridge.approvals import ApprovalStore
from devbridge.create_journal import CreateFileIdentity
from devbridge.replace_journal import ReplaceState, ReplaceTransactionJournal
from devbridge.replace_recovery import RecoveryAction, classify_replace_recovery
from devbridge.windows_native_fs_create import WindowsStagedFile
from devbridge.windows_native_fs_replace_spike import WindowsReplaceTarget
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain
from devbridge.windows_replace_recovery_executor import (
    WindowsReplaceRecoveryExecutionError,
    WindowsReplaceRecoveryExecutor,
    recovery_approval_binding,
)
from devbridge.windows_replace_recovery_observer import observe_replace_namespace

pytestmark = pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows recovery execution requires Windows local NTFS.",
)

TARGET = "settings.txt"
STAGE = ".__devbridge_replace_stage__" + "a" * 32
BACKUP = ".__devbridge_replace_backup__" + "b" * 32
OLD = b"original settings\n"
NEW = "replacement settings\nسلام".encode("utf-8")
OLD_HASH = hashlib.sha256(OLD).hexdigest()
NEW_HASH = hashlib.sha256(NEW).hexdigest()
CLIENT = "test-client"
SESSION = "test-session"
POLICY_VERSION = "test-policy-version"


def setup_transaction(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / TARGET).write_bytes(OLD)
    parent = WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True)
    with WindowsReplaceTarget.open_relative(parent, TARGET) as target:
        native_identity, size, links = target.inspect()
    assert size == len(OLD) and links == 1
    original = CreateFileIdentity(native_identity.volume_serial, native_identity.file_id.hex())
    journal = ReplaceTransactionJournal(tmp_path / "replace.sqlite3")
    record = journal.create(
        workspace="project",
        relative_path=TARGET,
        stage_name=STAGE,
        backup_name=BACKUP,
        parent_identity_chain=parent.identity_chain,
        original_identity=original,
        expected_old_sha256=OLD_HASH,
        expected_old_size_bytes=len(OLD),
        expected_new_sha256=NEW_HASH,
        expected_new_size_bytes=len(NEW),
    )
    return root, parent, journal, record, original


def create_ready_stage(parent, journal, record):
    with WindowsStagedFile.create_relative(parent, STAGE) as staged:
        staged.write_all(NEW)
        staged.flush()
        native_identity, size, links = staged.inspect()
    assert size == len(NEW) and links == 1
    identity = CreateFileIdentity(native_identity.volume_serial, native_identity.file_id.hex())
    record = journal.mark_stage_created(record.transaction_id, stage_identity=identity)
    record = journal.mark_ready(
        record.transaction_id,
        stage_identity=identity,
        observed_sha256=NEW_HASH,
        observed_size_bytes=len(NEW),
    )
    return record, identity


def preserve_original(parent, journal, record, original):
    with WindowsReplaceTarget.open_relative(parent, TARGET) as target:
        target.rename_no_replace(parent, BACKUP)
    return journal.mark_backup_preserved(
        record.transaction_id,
        backup_identity=original,
        observed_old_sha256=OLD_HASH,
        observed_old_size_bytes=len(OLD),
        target_absence_confirmed=True,
    )


def consume_recovery_approval(tmp_path, record, decision, snapshot):
    arguments, fingerprint = recovery_approval_binding(record, decision, snapshot, policy_version=POLICY_VERSION)
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    pending = store.create_request(
        client_id=CLIENT,
        session_id=SESSION,
        workspace=record.workspace,
        operation="file.recover",
        arguments=arguments,
        resource_fingerprint=fingerprint,
    )
    store.decide(pending.request_id, approved=True)
    return store.consume(
        pending.request_id,
        client_id=CLIENT,
        session_id=SESSION,
        workspace=record.workspace,
        operation="file.recover",
        arguments=arguments,
        resource_fingerprint=fingerprint,
    )


def get_decision(record, parent, snapshot):
    return classify_replace_recovery(
        record,
        observed_parent_identity_chain=parent.identity_chain,
        target=snapshot.target,
        stage=snapshot.stage,
        backup=snapshot.backup,
        observation_completeness=snapshot.completeness,
    )


def test_executor_aborts_preparing_transaction_only_with_consumed_approval(tmp_path):
    root, parent, journal, record, original = setup_transaction(tmp_path)
    try:
        with observe_replace_namespace(parent, record) as snapshot:
            decision = get_decision(record, parent, snapshot)
            assert decision.action is RecoveryAction.ABORT_NO_STAGE
            approval = consume_recovery_approval(tmp_path, record, decision, snapshot)
            outcome = WindowsReplaceRecoveryExecutor().execute(
                journal, record, parent, snapshot, decision,
                consumed_approval=approval,
                expected_client_id=CLIENT,
                expected_session_id=SESSION,
                expected_policy_version=POLICY_VERSION,
            )
        assert outcome.resulting_state is ReplaceState.ABORTED
        assert journal.get(record.transaction_id).state is ReplaceState.ABORTED
        assert (root / TARGET).read_bytes() == OLD
        assert original == record.original_identity
    finally:
        parent.close()


def test_executor_rejects_unconsumed_approval_without_mutating_stage(tmp_path):
    root, parent, journal, record, _original = setup_transaction(tmp_path)
    try:
        record, _stage = create_ready_stage(parent, journal, record)
        with observe_replace_namespace(parent, record) as snapshot:
            decision = get_decision(record, parent, snapshot)
            args, fingerprint = recovery_approval_binding(record, decision, snapshot, policy_version=POLICY_VERSION)
            store = ApprovalStore(tmp_path / "approvals.sqlite3")
            pending = store.create_request(
                client_id=CLIENT,
                session_id=SESSION,
                workspace=record.workspace,
                operation="file.recover",
                arguments=args,
                resource_fingerprint=fingerprint,
            )
            approved = store.decide(pending.request_id, approved=True)
            with pytest.raises(WindowsReplaceRecoveryExecutionError, match="not consumed"):
                WindowsReplaceRecoveryExecutor().execute(
                    journal, record, parent, snapshot, decision,
                    consumed_approval=approved,
                    expected_client_id=CLIENT,
                    expected_session_id=SESSION,
                    expected_policy_version=POLICY_VERSION,
                )
        assert (root / TARGET).read_bytes() == OLD
        assert (root / STAGE).read_bytes() == NEW
        assert journal.get(record.transaction_id).state is ReplaceState.READY
    finally:
        parent.close()


def test_executor_removes_only_exact_stage_then_aborts_prebackup_transaction(tmp_path):
    root, parent, journal, record, _original = setup_transaction(tmp_path)
    try:
        record, stage_identity = create_ready_stage(parent, journal, record)
        with observe_replace_namespace(parent, record) as snapshot:
            decision = get_decision(record, parent, snapshot)
            assert decision.action is RecoveryAction.REMOVE_EXACT_STAGE
            approval = consume_recovery_approval(tmp_path, record, decision, snapshot)
            outcome = WindowsReplaceRecoveryExecutor().execute(
                journal, record, parent, snapshot, decision,
                consumed_approval=approval,
                expected_client_id=CLIENT,
                expected_session_id=SESSION,
                expected_policy_version=POLICY_VERSION,
            )
        assert outcome.resulting_state is ReplaceState.ABORTED
        assert not (root / STAGE).exists()
        assert (root / TARGET).read_bytes() == OLD
        assert journal.get(record.transaction_id).state is ReplaceState.ABORTED
        assert stage_identity == record.stage_identity
    finally:
        parent.close()


def test_executor_removes_stage_then_restores_exact_original_backup_in_two_approvals(tmp_path):
    root, parent, journal, record, original = setup_transaction(tmp_path)
    try:
        record, _stage_identity = create_ready_stage(parent, journal, record)
        record = preserve_original(parent, journal, record, original)

        with observe_replace_namespace(parent, record) as snapshot:
            decision = get_decision(record, parent, snapshot)
            assert decision.action is RecoveryAction.REMOVE_EXACT_STAGE
            approval = consume_recovery_approval(tmp_path, record, decision, snapshot)
            first = WindowsReplaceRecoveryExecutor().execute(
                journal, record, parent, snapshot, decision,
                consumed_approval=approval,
                expected_client_id=CLIENT,
                expected_session_id=SESSION,
                expected_policy_version=POLICY_VERSION,
            )
        assert first.resulting_state is ReplaceState.STAGE_CLEANUP_PENDING
        assert not (root / STAGE).exists()
        assert not (root / TARGET).exists()
        assert (root / BACKUP).read_bytes() == OLD

        pending = journal.get(record.transaction_id)
        with observe_replace_namespace(parent, pending) as snapshot:
            decision = get_decision(pending, parent, snapshot)
            assert decision.action is RecoveryAction.RESTORE_ORIGINAL_BACKUP
            approval = consume_recovery_approval(tmp_path, pending, decision, snapshot)
            second = WindowsReplaceRecoveryExecutor().execute(
                journal, pending, parent, snapshot, decision,
                consumed_approval=approval,
                expected_client_id=CLIENT,
                expected_session_id=SESSION,
                expected_policy_version=POLICY_VERSION,
            )
        assert second.resulting_state is ReplaceState.RESTORED
        assert (root / TARGET).read_bytes() == OLD
        assert not (root / BACKUP).exists()
        assert not (root / STAGE).exists()
        assert journal.get(record.transaction_id).state is ReplaceState.RESTORED
    finally:
        parent.close()


def test_executor_restores_original_with_no_replace_and_refuses_target_collision(tmp_path):
    root, parent, journal, record, original = setup_transaction(tmp_path)
    try:
        record, _stage_identity = create_ready_stage(parent, journal, record)
        record = preserve_original(parent, journal, record, original)
        # Remove the stage using its exact HANDLE to reach the restore-only state.
        with observe_replace_namespace(parent, record) as snapshot:
            snapshot.stage_file.mark_delete()
        # The context manager above closes the stage HANDLE before checking absence.
        record = journal.mark_stage_cleanup_pending(record.transaction_id, stage_identity=record.stage_identity)
        with observe_replace_namespace(parent, record) as snapshot:
            decision = get_decision(record, parent, snapshot)
            assert decision.action is RecoveryAction.RESTORE_ORIGINAL_BACKUP
            (root / TARGET).write_bytes(b"unrelated file")
            approval = consume_recovery_approval(tmp_path, record, decision, snapshot)
            with pytest.raises(WindowsReplaceRecoveryExecutionError, match="without replacing"):
                WindowsReplaceRecoveryExecutor().execute(
                    journal, record, parent, snapshot, decision,
                    consumed_approval=approval,
                    expected_client_id=CLIENT,
                    expected_session_id=SESSION,
                    expected_policy_version=POLICY_VERSION,
                )
        assert (root / TARGET).read_bytes() == b"unrelated file"
        assert (root / BACKUP).read_bytes() == OLD
    finally:
        parent.close()


def test_executor_reconciles_crash_after_backup_restore_without_second_rename(tmp_path):
    root, parent, journal, record, original = setup_transaction(tmp_path)
    try:
        record, _stage_identity = create_ready_stage(parent, journal, record)
        record = preserve_original(parent, journal, record, original)
        with observe_replace_namespace(parent, record) as snapshot:
            snapshot.stage_file.mark_delete()
        record = journal.mark_stage_cleanup_pending(record.transaction_id, stage_identity=record.stage_identity)
        with WindowsReplaceTarget.open_relative(parent, BACKUP) as backup:
            backup.rename_no_replace(parent, TARGET)

        with observe_replace_namespace(parent, record) as snapshot:
            decision = get_decision(record, parent, snapshot)
            assert decision.action is RecoveryAction.MARK_RESTORED
            approval = consume_recovery_approval(tmp_path, record, decision, snapshot)
            outcome = WindowsReplaceRecoveryExecutor().execute(
                journal, record, parent, snapshot, decision,
                consumed_approval=approval,
                expected_client_id=CLIENT,
                expected_session_id=SESSION,
                expected_policy_version=POLICY_VERSION,
            )
        assert outcome.resulting_state is ReplaceState.RESTORED
        assert (root / TARGET).read_bytes() == OLD
        assert not (root / BACKUP).exists()
        assert journal.get(record.transaction_id).state is ReplaceState.RESTORED
    finally:
        parent.close()


def test_executor_reconciles_publish_after_crash_without_replaying_rename(tmp_path):
    root, parent, journal, record, original = setup_transaction(tmp_path)
    try:
        record, stage_identity = create_ready_stage(parent, journal, record)
        record = preserve_original(parent, journal, record, original)
        with WindowsReplaceTarget.open_relative(parent, STAGE) as stage:
            stage.rename_no_replace(parent, TARGET)

        with observe_replace_namespace(parent, record) as snapshot:
            decision = get_decision(record, parent, snapshot)
            assert decision.action is RecoveryAction.MARK_PUBLISHED
            approval = consume_recovery_approval(tmp_path, record, decision, snapshot)
            outcome = WindowsReplaceRecoveryExecutor().execute(
                journal, record, parent, snapshot, decision,
                consumed_approval=approval,
                expected_client_id=CLIENT,
                expected_session_id=SESSION,
                expected_policy_version=POLICY_VERSION,
            )
        assert outcome.resulting_state is ReplaceState.PUBLISHED
        assert (root / TARGET).read_bytes() == NEW
        assert (root / BACKUP).read_bytes() == OLD
        assert journal.get(record.transaction_id).state is ReplaceState.PUBLISHED
        assert journal.get(record.transaction_id).stage_identity == stage_identity
    finally:
        parent.close()


def test_executor_rejects_approval_from_different_client(tmp_path):
    root, parent, journal, record, _original = setup_transaction(tmp_path)
    try:
        with observe_replace_namespace(parent, record) as snapshot:
            decision = get_decision(record, parent, snapshot)
            approval = consume_recovery_approval(tmp_path, record, decision, snapshot)
            with pytest.raises(WindowsReplaceRecoveryExecutionError, match="does not match"):
                WindowsReplaceRecoveryExecutor().execute(
                    journal, record, parent, snapshot, decision,
                    consumed_approval=approval,
                    expected_client_id="another-client",
                    expected_session_id=SESSION,
                    expected_policy_version=POLICY_VERSION,
                )
        assert (root / TARGET).read_bytes() == OLD
        assert journal.get(record.transaction_id).state is ReplaceState.PREPARING
    finally:
        parent.close()


def test_executor_reconciles_backup_rename_after_crash_with_separate_approval(tmp_path):
    root, parent, journal, record, original = setup_transaction(tmp_path)
    try:
        record, _stage_identity = create_ready_stage(parent, journal, record)
        record = journal.mark_backup_preserve_pending(
            record.transaction_id,
            stage_identity=record.stage_identity,
        )
        with WindowsReplaceTarget.open_relative(parent, TARGET) as target:
            target.rename_no_replace(parent, BACKUP)

        with observe_replace_namespace(parent, record) as snapshot:
            decision = get_decision(record, parent, snapshot)
            assert decision.action is RecoveryAction.MARK_BACKUP_PRESERVED
            approval = consume_recovery_approval(tmp_path, record, decision, snapshot)
            outcome = WindowsReplaceRecoveryExecutor().execute(
                journal, record, parent, snapshot, decision,
                consumed_approval=approval,
                expected_client_id=CLIENT,
                expected_session_id=SESSION,
                expected_policy_version=POLICY_VERSION,
            )
        assert outcome.resulting_state is ReplaceState.BACKUP_PRESERVED
        assert journal.get(record.transaction_id).backup_identity == original
        assert not (root / TARGET).exists()
        assert (root / BACKUP).read_bytes() == OLD
        assert (root / STAGE).read_bytes() == NEW
    finally:
        parent.close()
