from __future__ import annotations

import hashlib

import pytest

from devbridge.create_journal import CreateFileIdentity
from devbridge.replace_journal import (
    ReplaceReason,
    ReplaceState,
    ReplaceTransactionJournal,
)
from devbridge.replace_recovery import (
    ObservationCompleteness,
    RecoveryAction,
    ReplaceFileObservation,
    classify_replace_recovery,
)

PARENT = (
    "0000000000001234:" + "1" * 32,
    "0000000000001234:" + "2" * 32,
)
CHANGED_PARENT = (PARENT[0], "0000000000001234:" + "9" * 32)
ORIGINAL = CreateFileIdentity(0x1234, "a" * 32)
STAGE = CreateFileIdentity(0x1234, "b" * 32)
OTHER = CreateFileIdentity(0x1234, "f" * 32)
OLD = b"old configuration"
NEW = b"new configuration"
OLD_HASH = hashlib.sha256(OLD).hexdigest()
NEW_HASH = hashlib.sha256(NEW).hexdigest()
STAGE_NAME = ".__devbridge_replace_stage__" + "c" * 32
BACKUP_NAME = ".__devbridge_replace_backup__" + "d" * 32


def make_record(tmp_path, state: ReplaceState):
    journal = ReplaceTransactionJournal(tmp_path / "replace.sqlite3")
    record = journal.create(
        workspace="project",
        relative_path="config/settings.txt",
        stage_name=STAGE_NAME,
        backup_name=BACKUP_NAME,
        parent_identity_chain=PARENT,
        original_identity=ORIGINAL,
        expected_old_sha256=OLD_HASH,
        expected_old_size_bytes=len(OLD),
        expected_new_sha256=NEW_HASH,
        expected_new_size_bytes=len(NEW),
    )
    if state in (
        ReplaceState.STAGED, ReplaceState.READY, ReplaceState.BACKUP_PRESERVED,
        ReplaceState.PUBLISHED, ReplaceState.CLEANUP_PENDING, ReplaceState.RECOVERY_REQUIRED,
        ReplaceState.BACKUP_PRESERVE_PENDING, ReplaceState.STAGE_CLEANUP_PENDING,
        ReplaceState.RESTORED,
    ):
        record = journal.mark_stage_created(record.transaction_id, stage_identity=STAGE)
    if state in (
        ReplaceState.READY, ReplaceState.BACKUP_PRESERVED, ReplaceState.PUBLISHED,
        ReplaceState.CLEANUP_PENDING, ReplaceState.BACKUP_PRESERVE_PENDING,
        ReplaceState.STAGE_CLEANUP_PENDING, ReplaceState.RESTORED,
    ):
        record = journal.mark_ready(
            record.transaction_id,
            stage_identity=STAGE,
            observed_sha256=NEW_HASH,
            observed_size_bytes=len(NEW),
        )
    if state in (
        ReplaceState.BACKUP_PRESERVED, ReplaceState.PUBLISHED, ReplaceState.CLEANUP_PENDING,
    ):
        record = journal.mark_backup_preserved(
            record.transaction_id,
            backup_identity=ORIGINAL,
            observed_old_sha256=OLD_HASH,
            observed_old_size_bytes=len(OLD),
            target_absence_confirmed=True,
        )
    if state is ReplaceState.BACKUP_PRESERVE_PENDING:
        record = journal.mark_backup_preserve_pending(
            record.transaction_id,
            stage_identity=STAGE,
        )
    if state is ReplaceState.STAGE_CLEANUP_PENDING:
        record = journal.mark_stage_cleanup_pending(
            record.transaction_id,
            stage_identity=STAGE,
        )
    if state is ReplaceState.RESTORED:
        record = journal.mark_backup_preserved(
            record.transaction_id,
            backup_identity=ORIGINAL,
            observed_old_sha256=OLD_HASH,
            observed_old_size_bytes=len(OLD),
            target_absence_confirmed=True,
        )
        record = journal.mark_stage_cleanup_pending(
            record.transaction_id,
            stage_identity=STAGE,
        )
        record = journal.mark_restored(
            record.transaction_id,
            restored_target_identity=ORIGINAL,
            observed_old_sha256=OLD_HASH,
            observed_old_size_bytes=len(OLD),
            backup_absence_confirmed=True,
            stage_absence_confirmed=True,
        )
    if state is ReplaceState.PUBLISHED:
        record = journal.mark_published(
            record.transaction_id,
            published_identity=STAGE,
            observed_sha256=NEW_HASH,
            observed_size_bytes=len(NEW),
        )
    if state is ReplaceState.CLEANUP_PENDING:
        record = journal.mark_published(
            record.transaction_id,
            published_identity=STAGE,
            observed_sha256=NEW_HASH,
            observed_size_bytes=len(NEW),
        )
        record = journal.mark_cleanup_pending(record.transaction_id)
    if state is ReplaceState.ABORTED:
        record = journal.mark_aborted(
            record.transaction_id,
            original_identity=ORIGINAL,
            observed_old_sha256=OLD_HASH,
            observed_old_size_bytes=len(OLD),
        )
    if state is ReplaceState.RECOVERY_REQUIRED:
        record = journal.mark_recovery_required(
            record.transaction_id,
            reason=ReplaceReason.OPERATOR_INTERVENTION,
        )
    return record


def observation(identity=ORIGINAL, *, digest=OLD_HASH, size=len(OLD), links=1,
                reparse=False, directory=False, delete_pending=False):
    return ReplaceFileObservation(
        identity=identity,
        link_count=links,
        reparse_point=reparse,
        directory=directory,
        delete_pending=delete_pending,
        content_sha256=digest,
        content_size_bytes=size,
    )


def classify(record, *, target=None, stage=None, backup=None, parent=PARENT,
             completeness=ObservationCompleteness.COMPLETE):
    return classify_replace_recovery(
        record,
        observed_parent_identity_chain=parent,
        target=target,
        stage=stage,
        backup=backup,
        observation_completeness=completeness,
    )


def test_preparing_with_unchanged_original_and_absent_stage_can_abort(tmp_path):
    record = make_record(tmp_path, ReplaceState.PREPARING)
    decision = classify(record, target=observation())

    assert decision.action is RecoveryAction.ABORT_NO_STAGE


def test_incomplete_observation_never_treats_missing_names_as_absent(tmp_path):
    record = make_record(tmp_path, ReplaceState.PREPARING)
    decision = classify(
        record,
        target=None,
        completeness=ObservationCompleteness.INCOMPLETE,
    )
    assert decision.action is RecoveryAction.MANUAL_REVIEW
    assert "absence is not established" in decision.reason


def test_parent_identity_change_always_requires_manual_review(tmp_path):
    record = make_record(tmp_path, ReplaceState.READY)
    decision = classify(
        record,
        target=observation(),
        stage=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
        parent=CHANGED_PARENT,
    )
    assert decision.action is RecoveryAction.MANUAL_REVIEW
    assert "Parent HANDLE identity chain changed" in decision.reason


def test_preparing_stage_without_journal_identity_requires_manual_review(tmp_path):
    record = make_record(tmp_path, ReplaceState.PREPARING)
    decision = classify(
        record,
        target=observation(),
        stage=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
    )
    assert decision.action is RecoveryAction.MANUAL_REVIEW
    assert "never recorded its identity" in decision.reason


def test_staged_with_exact_stage_and_unchanged_target_allows_exact_handle_cleanup(tmp_path):
    record = make_record(tmp_path, ReplaceState.STAGED)
    decision = classify(
        record,
        target=observation(),
        stage=observation(STAGE, digest=None, size=None),
    )
    assert decision.action is RecoveryAction.REMOVE_EXACT_STAGE
    assert decision.expected_stage_identity == STAGE


def test_ready_requires_exact_new_content_before_stage_cleanup(tmp_path):
    record = make_record(tmp_path, ReplaceState.READY)
    decision = classify(
        record,
        target=observation(),
        stage=observation(STAGE, digest=NEW_HASH, size=len(NEW) + 1),
    )
    assert decision.action is RecoveryAction.MANUAL_REVIEW
    assert "READY stage content differs" in decision.reason


def test_ready_with_matching_stage_and_original_can_remove_only_exact_stage(tmp_path):
    record = make_record(tmp_path, ReplaceState.READY)
    decision = classify(
        record,
        target=observation(),
        stage=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
    )
    assert decision.action is RecoveryAction.REMOVE_EXACT_STAGE


def test_missing_journalled_stage_requires_review_even_when_original_is_unchanged(tmp_path):
    record = make_record(tmp_path, ReplaceState.STAGED)
    decision = classify(record, target=observation(), stage=None)
    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_changed_original_target_content_requires_review(tmp_path):
    record = make_record(tmp_path, ReplaceState.READY)
    decision = classify(
        record,
        target=observation(digest="0" * 64),
        stage=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
    )
    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_backup_preserved_gap_with_stage_recommends_exact_stage_cleanup_first(tmp_path):
    record = make_record(tmp_path, ReplaceState.BACKUP_PRESERVED)
    decision = classify(
        record,
        target=None,
        stage=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
        backup=observation(),
    )
    assert decision.action is RecoveryAction.REMOVE_EXACT_STAGE
    assert decision.expected_backup_identity == ORIGINAL


def test_backup_preserved_gap_with_stage_absent_can_recommend_original_restore(tmp_path):
    record = make_record(tmp_path, ReplaceState.BACKUP_PRESERVED)
    decision = classify(
        record,
        target=None,
        stage=None,
        backup=observation(),
    )
    assert decision.action is RecoveryAction.RESTORE_ORIGINAL_BACKUP


def test_backup_preserved_after_publish_can_reconcile_without_replaying_rename(tmp_path):
    record = make_record(tmp_path, ReplaceState.BACKUP_PRESERVED)
    decision = classify(
        record,
        target=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
        stage=None,
        backup=observation(),
    )
    assert decision.action is RecoveryAction.MARK_PUBLISHED


def test_backup_preserved_with_unrelated_target_never_overwrites_it(tmp_path):
    record = make_record(tmp_path, ReplaceState.BACKUP_PRESERVED)
    decision = classify(
        record,
        target=observation(OTHER, digest=OLD_HASH, size=len(OLD)),
        stage=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
        backup=observation(),
    )
    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_backup_preserved_requires_exact_original_backup_identity(tmp_path):
    record = make_record(tmp_path, ReplaceState.BACKUP_PRESERVED)
    decision = classify(
        record,
        target=None,
        stage=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
        backup=observation(OTHER),
    )
    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_backup_preserved_requires_original_backup_content(tmp_path):
    record = make_record(tmp_path, ReplaceState.BACKUP_PRESERVED)
    decision = classify(
        record,
        target=None,
        stage=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
        backup=observation(digest="0" * 64),
    )
    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_backup_preserved_stage_content_mismatch_requires_review(tmp_path):
    record = make_record(tmp_path, ReplaceState.BACKUP_PRESERVED)
    decision = classify(
        record,
        target=None,
        stage=observation(STAGE, digest="0" * 64, size=len(NEW)),
        backup=observation(),
    )
    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_both_stage_and_target_names_for_same_identity_require_review(tmp_path):
    record = make_record(tmp_path, ReplaceState.BACKUP_PRESERVED)
    decision = classify(
        record,
        target=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
        stage=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
        backup=observation(),
    )
    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_published_exact_target_and_backup_are_kept_without_mutation(tmp_path):
    record = make_record(tmp_path, ReplaceState.PUBLISHED)
    decision = classify(
        record,
        target=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
        stage=None,
        backup=observation(),
    )
    assert decision.action is RecoveryAction.KEEP_PUBLISHED


def test_published_missing_backup_requires_manual_review(tmp_path):
    record = make_record(tmp_path, ReplaceState.PUBLISHED)
    decision = classify(
        record,
        target=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
        stage=None,
        backup=None,
    )
    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_published_changed_target_content_requires_manual_review(tmp_path):
    record = make_record(tmp_path, ReplaceState.PUBLISHED)
    decision = classify(
        record,
        target=observation(STAGE, digest="0" * 64, size=len(NEW)),
        stage=None,
        backup=observation(),
    )
    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_aborted_transaction_with_original_only_needs_no_action(tmp_path):
    record = make_record(tmp_path, ReplaceState.ABORTED)
    decision = classify(record, target=observation())
    assert decision.action is RecoveryAction.NO_ACTION


def test_aborted_transaction_with_leftover_stage_requires_review(tmp_path):
    record = make_record(tmp_path, ReplaceState.ABORTED)
    decision = classify(
        record,
        target=observation(),
        stage=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
    )
    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_cleanup_pending_is_never_automatically_cleaned(tmp_path):
    record = make_record(tmp_path, ReplaceState.CLEANUP_PENDING)
    decision = classify(
        record,
        target=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
        backup=observation(),
    )
    assert decision.action is RecoveryAction.MANUAL_REVIEW
    assert "cleanup is not implemented" in decision.reason


def test_recovery_required_never_auto_resolves(tmp_path):
    record = make_record(tmp_path, ReplaceState.RECOVERY_REQUIRED)
    decision = classify(record, target=observation())
    assert decision.action is RecoveryAction.MANUAL_REVIEW


@pytest.mark.parametrize(
    "unsafe",
    [
        observation(links=2),
        observation(reparse=True),
        observation(directory=True),
        observation(delete_pending=True),
    ],
)
def test_unsafe_target_metadata_requires_manual_review(tmp_path, unsafe):
    record = make_record(tmp_path, ReplaceState.PREPARING)
    decision = classify(record, target=unsafe)
    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_observation_requires_digest_and_size_as_a_pair():
    with pytest.raises(ValueError, match="supplied together"):
        ReplaceFileObservation(identity=ORIGINAL, link_count=1, content_sha256=OLD_HASH)


def test_invalid_observation_type_fails_closed():
    with pytest.raises(TypeError):
        ReplaceFileObservation(identity=object(), link_count=1)


def test_backup_preserved_original_already_restored_can_reconcile_journal(tmp_path):
    record = make_record(tmp_path, ReplaceState.BACKUP_PRESERVED)
    decision = classify(
        record,
        target=observation(),
        stage=None,
        backup=None,
    )
    assert decision.action is RecoveryAction.MARK_RESTORED


def test_stage_cleanup_pending_with_stage_present_retries_exact_stage_cleanup(tmp_path):
    record = make_record(tmp_path, ReplaceState.STAGE_CLEANUP_PENDING)
    decision = classify(
        record,
        target=observation(),
        stage=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
        backup=None,
    )
    assert decision.action is RecoveryAction.REMOVE_EXACT_STAGE


def test_stage_cleanup_pending_with_stage_absent_can_abort_before_backup(tmp_path):
    record = make_record(tmp_path, ReplaceState.STAGE_CLEANUP_PENDING)
    decision = classify(record, target=observation(), stage=None, backup=None)
    assert decision.action is RecoveryAction.ABORT_NO_STAGE


def test_stage_cleanup_pending_after_backup_with_stage_absent_can_restore(tmp_path):
    journal = ReplaceTransactionJournal(tmp_path / "replace.sqlite3")
    record = journal.create(
        workspace="project",
        relative_path="config/settings.txt",
        stage_name=STAGE_NAME,
        backup_name=BACKUP_NAME,
        parent_identity_chain=PARENT,
        original_identity=ORIGINAL,
        expected_old_sha256=OLD_HASH,
        expected_old_size_bytes=len(OLD),
        expected_new_sha256=NEW_HASH,
        expected_new_size_bytes=len(NEW),
    )
    record = journal.mark_stage_created(record.transaction_id, stage_identity=STAGE)
    record = journal.mark_ready(
        record.transaction_id,
        stage_identity=STAGE,
        observed_sha256=NEW_HASH,
        observed_size_bytes=len(NEW),
    )
    record = journal.mark_backup_preserved(
        record.transaction_id,
        backup_identity=ORIGINAL,
        observed_old_sha256=OLD_HASH,
        observed_old_size_bytes=len(OLD),
        target_absence_confirmed=True,
    )
    record = journal.mark_stage_cleanup_pending(record.transaction_id, stage_identity=STAGE)
    decision = classify(
        record,
        target=None,
        stage=None,
        backup=observation(),
    )
    assert decision.action is RecoveryAction.RESTORE_ORIGINAL_BACKUP


def test_restored_transaction_with_original_only_needs_no_action(tmp_path):
    record = make_record(tmp_path, ReplaceState.RESTORED)
    decision = classify(record, target=observation(), stage=None, backup=None)
    assert decision.action is RecoveryAction.NO_ACTION


def test_cleanup_pending_can_remove_exact_partial_stage_by_identity(tmp_path):
    journal = ReplaceTransactionJournal(tmp_path / "replace.sqlite3")
    record = journal.create(
        workspace="project",
        relative_path="config/settings.txt",
        stage_name=STAGE_NAME,
        backup_name=BACKUP_NAME,
        parent_identity_chain=PARENT,
        original_identity=ORIGINAL,
        expected_old_sha256=OLD_HASH,
        expected_old_size_bytes=len(OLD),
        expected_new_sha256=NEW_HASH,
        expected_new_size_bytes=len(NEW),
    )
    record = journal.mark_stage_created(record.transaction_id, stage_identity=STAGE)
    record = journal.mark_stage_cleanup_pending(record.transaction_id, stage_identity=STAGE)
    decision = classify(
        record,
        target=observation(),
        stage=observation(STAGE, digest=None, size=None),
        backup=None,
    )
    assert decision.action is RecoveryAction.REMOVE_EXACT_STAGE


def test_stage_cleanup_pending_with_restored_original_reconciles_journal(tmp_path):
    journal = ReplaceTransactionJournal(tmp_path / "replace.sqlite3")
    record = journal.create(
        workspace="project",
        relative_path="config/settings.txt",
        stage_name=STAGE_NAME,
        backup_name=BACKUP_NAME,
        parent_identity_chain=PARENT,
        original_identity=ORIGINAL,
        expected_old_sha256=OLD_HASH,
        expected_old_size_bytes=len(OLD),
        expected_new_sha256=NEW_HASH,
        expected_new_size_bytes=len(NEW),
    )
    record = journal.mark_stage_created(record.transaction_id, stage_identity=STAGE)
    record = journal.mark_ready(
        record.transaction_id,
        stage_identity=STAGE,
        observed_sha256=NEW_HASH,
        observed_size_bytes=len(NEW),
    )
    record = journal.mark_backup_preserved(
        record.transaction_id,
        backup_identity=ORIGINAL,
        observed_old_sha256=OLD_HASH,
        observed_old_size_bytes=len(OLD),
        target_absence_confirmed=True,
    )
    record = journal.mark_stage_cleanup_pending(record.transaction_id, stage_identity=STAGE)
    decision = classify(
        record,
        target=observation(),
        stage=None,
        backup=None,
    )
    assert decision.action is RecoveryAction.MARK_RESTORED


def test_backup_preserved_original_restored_with_stage_remaining_cleans_exact_stage(tmp_path):
    record = make_record(tmp_path, ReplaceState.BACKUP_PRESERVED)
    decision = classify(
        record,
        target=observation(),
        stage=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
        backup=None,
    )
    assert decision.action is RecoveryAction.REMOVE_EXACT_STAGE


def test_backup_preserve_pending_before_rename_recommends_exact_stage_cleanup(tmp_path):
    record = make_record(tmp_path, ReplaceState.BACKUP_PRESERVE_PENDING)
    decision = classify(
        record,
        target=observation(),
        stage=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
        backup=None,
    )
    assert decision.action is RecoveryAction.REMOVE_EXACT_STAGE


def test_backup_preserve_pending_after_rename_reconciles_backup_identity(tmp_path):
    record = make_record(tmp_path, ReplaceState.BACKUP_PRESERVE_PENDING)
    decision = classify(
        record,
        target=None,
        stage=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
        backup=observation(),
    )
    assert decision.action is RecoveryAction.MARK_BACKUP_PRESERVED


def test_backup_preserve_pending_with_unrelated_backup_is_manual(tmp_path):
    record = make_record(tmp_path, ReplaceState.BACKUP_PRESERVE_PENDING)
    decision = classify(
        record,
        target=None,
        stage=observation(STAGE, digest=NEW_HASH, size=len(NEW)),
        backup=observation(CreateFileIdentity(ORIGINAL.volume_serial, "f" * 32)),
    )
    assert decision.action is RecoveryAction.MANUAL_REVIEW
