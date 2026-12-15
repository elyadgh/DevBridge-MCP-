from __future__ import annotations

import hashlib
import sqlite3

import pytest

from devbridge.create_journal import CreateFileIdentity
from devbridge.replace_journal import (
    MAX_REPLACE_BYTES,
    ReplaceJournalConflict,
    ReplaceJournalError,
    ReplaceState,
    ReplaceTransactionJournal,
    ReplaceReason,
)

PARENT = (
    "0000000000001234:" + "1" * 32,
    "0000000000001234:" + "2" * 32,
)
ORIGINAL = CreateFileIdentity(0x1234, "a" * 32)
STAGE = CreateFileIdentity(0x1234, "b" * 32)
OLD = b"before\n"
NEW = "after\nسلام".encode("utf-8")
OLD_HASH = hashlib.sha256(OLD).hexdigest()
NEW_HASH = hashlib.sha256(NEW).hexdigest()
STAGE_NAME = ".__devbridge_replace_stage__" + "c" * 32
BACKUP_NAME = ".__devbridge_replace_backup__" + "d" * 32


def make_journal(tmp_path, *, clock=lambda: 100.0):
    return ReplaceTransactionJournal(tmp_path / "state.sqlite3", clock=clock)


def make_record(journal):
    return journal.create(
        workspace="project",
        relative_path="src/settings.txt",
        stage_name=STAGE_NAME,
        backup_name=BACKUP_NAME,
        parent_identity_chain=PARENT,
        original_identity=ORIGINAL,
        expected_old_sha256=OLD_HASH,
        expected_old_size_bytes=len(OLD),
        expected_new_sha256=NEW_HASH,
        expected_new_size_bytes=len(NEW),
    )


def stage_record(journal):
    record = make_record(journal)
    return journal.mark_stage_created(record.transaction_id, stage_identity=STAGE)


def ready_record(journal):
    record = stage_record(journal)
    return journal.mark_ready(
        record.transaction_id,
        stage_identity=STAGE,
        observed_sha256=NEW_HASH,
        observed_size_bytes=len(NEW),
    )


def backup_record(journal):
    record = ready_record(journal)
    return journal.mark_backup_preserved(
        record.transaction_id,
        backup_identity=ORIGINAL,
        observed_old_sha256=OLD_HASH,
        observed_old_size_bytes=len(OLD),
        target_absence_confirmed=True,
    )


def test_create_persists_original_and_approval_digests(tmp_path):
    journal = make_journal(tmp_path)
    record = make_record(journal)

    assert record.state is ReplaceState.PREPARING
    assert record.original_identity == ORIGINAL
    assert record.parent_identity_chain == PARENT
    assert record.expected_old_sha256 == OLD_HASH
    assert record.expected_new_sha256 == NEW_HASH
    assert journal.list_recovery_candidates() == (record,)


def test_full_journal_state_machine_binds_backup_and_published_target(tmp_path):
    journal = make_journal(tmp_path)
    record = backup_record(journal)

    published = journal.mark_published(
        record.transaction_id,
        published_identity=STAGE,
        observed_sha256=NEW_HASH,
        observed_size_bytes=len(NEW),
    )
    assert published.state is ReplaceState.PUBLISHED
    assert published.backup_identity == ORIGINAL
    assert published.stage_identity == STAGE
    assert published not in journal.list_recovery_candidates()

    events = journal.audit_events(record.transaction_id)
    assert [event["state"] for event in events] == [
        "preparing", "staged", "ready", "backup_preserved", "published"
    ]


def test_wrong_stage_identity_cannot_become_ready(tmp_path):
    journal = make_journal(tmp_path)
    record = stage_record(journal)

    with pytest.raises(ReplaceJournalConflict, match="exact journalled stage"):
        journal.mark_ready(
            record.transaction_id,
            stage_identity=ORIGINAL,
            observed_sha256=NEW_HASH,
            observed_size_bytes=len(NEW),
        )
    assert journal.get(record.transaction_id).state is ReplaceState.STAGED


def test_wrong_new_digest_cannot_become_ready(tmp_path):
    journal = make_journal(tmp_path)
    record = stage_record(journal)

    with pytest.raises(ReplaceJournalConflict, match="differs from the approved"):
        journal.mark_ready(
            record.transaction_id,
            stage_identity=STAGE,
            observed_sha256="0" * 64,
            observed_size_bytes=len(NEW),
        )
    assert journal.get(record.transaction_id).state is ReplaceState.STAGED


def test_backup_must_be_exact_original_identity_and_absence_confirmed(tmp_path):
    journal = make_journal(tmp_path)
    record = ready_record(journal)

    with pytest.raises(ReplaceJournalConflict, match="exact original"):
        journal.mark_backup_preserved(
            record.transaction_id,
            backup_identity=STAGE,
            observed_old_sha256=OLD_HASH,
            observed_old_size_bytes=len(OLD),
            target_absence_confirmed=True,
        )
    with pytest.raises(ValueError, match="Target absence"):
        journal.mark_backup_preserved(
            record.transaction_id,
            backup_identity=ORIGINAL,
            observed_old_sha256=OLD_HASH,
            observed_old_size_bytes=len(OLD),
            target_absence_confirmed=False,
        )
    assert journal.get(record.transaction_id).state is ReplaceState.READY


def test_publish_requires_backup_preserved_and_exact_stage_and_content(tmp_path):
    journal = make_journal(tmp_path)
    record = backup_record(journal)

    with pytest.raises(ReplaceJournalConflict, match="exact staged file"):
        journal.mark_published(
            record.transaction_id,
            published_identity=ORIGINAL,
            observed_sha256=NEW_HASH,
            observed_size_bytes=len(NEW),
        )
    with pytest.raises(ReplaceJournalConflict, match="differs from approved"):
        journal.mark_published(
            record.transaction_id,
            published_identity=STAGE,
            observed_sha256="0" * 64,
            observed_size_bytes=len(NEW),
        )
    assert journal.get(record.transaction_id).state is ReplaceState.BACKUP_PRESERVED


def test_original_identity_must_be_on_parent_volume(tmp_path):
    journal = make_journal(tmp_path)
    with pytest.raises(ReplaceJournalConflict, match="parent directory volume"):
        journal.create(
            workspace="project",
            relative_path="a.txt",
            stage_name=STAGE_NAME,
            backup_name=BACKUP_NAME,
            parent_identity_chain=PARENT,
            original_identity=CreateFileIdentity(0x9999, "a" * 32),
            expected_old_sha256=OLD_HASH,
            expected_old_size_bytes=len(OLD),
            expected_new_sha256=NEW_HASH,
            expected_new_size_bytes=len(NEW),
        )


@pytest.mark.parametrize(
    ("stage_name", "backup_name"),
    [
        (BACKUP_NAME, BACKUP_NAME),
        ("bad-stage", BACKUP_NAME),
        (STAGE_NAME, "bad-backup"),
    ],
)
def test_names_must_be_valid_and_distinct(tmp_path, stage_name, backup_name):
    journal = make_journal(tmp_path)
    with pytest.raises(ValueError):
        journal.create(
            workspace="project",
            relative_path="src/settings.txt",
            stage_name=stage_name,
            backup_name=backup_name,
            parent_identity_chain=PARENT,
            original_identity=ORIGINAL,
            expected_old_sha256=OLD_HASH,
            expected_old_size_bytes=len(OLD),
            expected_new_sha256=NEW_HASH,
            expected_new_size_bytes=len(NEW),
        )


def test_content_limits_are_enforced(tmp_path):
    journal = make_journal(tmp_path)
    with pytest.raises(ValueError):
        journal.create(
            workspace="project",
            relative_path="file.txt",
            stage_name=STAGE_NAME,
            backup_name=BACKUP_NAME,
            parent_identity_chain=PARENT,
            original_identity=ORIGINAL,
            expected_old_sha256=OLD_HASH,
            expected_old_size_bytes=MAX_REPLACE_BYTES + 1,
            expected_new_sha256=NEW_HASH,
            expected_new_size_bytes=len(NEW),
        )


def test_abort_is_not_allowed_after_original_backup_was_moved(tmp_path):
    journal = make_journal(tmp_path)
    record = backup_record(journal)
    with pytest.raises(ReplaceJournalConflict, match="only before backup"):
        journal.mark_aborted(
            record.transaction_id,
            original_identity=ORIGINAL,
            observed_old_sha256=OLD_HASH,
            observed_old_size_bytes=len(OLD),
            stage_cleanup_identity=STAGE,
        )
    assert journal.get(record.transaction_id).state is ReplaceState.BACKUP_PRESERVED


def test_prepublication_abort_requires_exact_original_and_exact_stage_cleanup(tmp_path):
    journal = make_journal(tmp_path)
    record = stage_record(journal)

    with pytest.raises(ReplaceJournalConflict, match="exact staged HANDLE"):
        journal.mark_aborted(
            record.transaction_id,
            original_identity=ORIGINAL,
            observed_old_sha256=OLD_HASH,
            observed_old_size_bytes=len(OLD),
            stage_cleanup_identity=ORIGINAL,
        )
    aborted = journal.mark_aborted(
        record.transaction_id,
        original_identity=ORIGINAL,
        observed_old_sha256=OLD_HASH,
        observed_old_size_bytes=len(OLD),
        stage_cleanup_identity=STAGE,
        stage_absence_confirmed=True,
    )
    assert aborted.state is ReplaceState.ABORTED
    assert aborted.stage_identity == STAGE


def test_changed_original_cannot_be_marked_aborted(tmp_path):
    journal = make_journal(tmp_path)
    record = make_record(journal)
    with pytest.raises(ReplaceJournalConflict, match="identity changed"):
        journal.mark_aborted(
            record.transaction_id,
            original_identity=STAGE,
            observed_old_sha256=OLD_HASH,
            observed_old_size_bytes=len(OLD),
        )
    assert journal.get(record.transaction_id).state is ReplaceState.PREPARING


def test_recovery_required_is_visible_and_does_not_auto_resolve(tmp_path):
    journal = make_journal(tmp_path)
    record = backup_record(journal)
    pending = journal.mark_recovery_required(
        record.transaction_id,
        reason=ReplaceReason.INCOMPLETE_OBSERVATION,
    )
    assert pending.state is ReplaceState.RECOVERY_REQUIRED
    assert pending.recovery_reason == ReplaceReason.INCOMPLETE_OBSERVATION.value
    assert journal.list_recovery_candidates() == (pending,)


def test_journal_corruption_fails_closed(tmp_path):
    journal = make_journal(tmp_path)
    record = make_record(journal)
    db = sqlite3.connect(tmp_path / "state.sqlite3")
    db.execute(
        "UPDATE replace_transactions SET state=? WHERE transaction_id=?",
        ("unknown-state", record.transaction_id),
    )
    db.commit()
    db.close()

    with pytest.raises(ReplaceJournalError, match="corrupt"):
        journal.get(record.transaction_id)


def test_audit_history_is_append_only_across_state_transitions(tmp_path):
    journal = make_journal(tmp_path)
    record = backup_record(journal)
    journal.mark_published(
        record.transaction_id,
        published_identity=STAGE,
        observed_sha256=NEW_HASH,
        observed_size_bytes=len(NEW),
    )
    events = journal.audit_events(record.transaction_id)
    assert len(events) == 5
    assert events[-1]["event"] == "published_target_verified"
    assert events[-1]["state"] == ReplaceState.PUBLISHED.value


def test_separate_create_and_replace_journals_share_one_sqlite_database(tmp_path):
    from devbridge.create_journal import CreateTransactionJournal

    database = tmp_path / "shared.sqlite3"
    create = CreateTransactionJournal(database)
    replace = ReplaceTransactionJournal(database)
    record = replace.create(
        workspace="project",
        relative_path="src/settings.txt",
        stage_name=STAGE_NAME,
        backup_name=BACKUP_NAME,
        parent_identity_chain=PARENT,
        original_identity=ORIGINAL,
        expected_old_sha256=OLD_HASH,
        expected_old_size_bytes=len(OLD),
        expected_new_sha256=NEW_HASH,
        expected_new_size_bytes=len(NEW),
    )
    assert replace.get(record.transaction_id).state is ReplaceState.PREPARING
    assert create.list_recovery_candidates() == ()


def test_stage_name_cannot_equal_target_name_case_insensitively(tmp_path):
    journal = make_journal(tmp_path)
    with pytest.raises(ValueError, match="case-insensitive collisions"):
        journal.create(
            workspace="project",
            relative_path=STAGE_NAME.upper(),
            stage_name=STAGE_NAME,
            backup_name=BACKUP_NAME,
            parent_identity_chain=PARENT,
            original_identity=ORIGINAL,
            expected_old_sha256=OLD_HASH,
            expected_old_size_bytes=len(OLD),
            expected_new_sha256=NEW_HASH,
            expected_new_size_bytes=len(NEW),
        )


def test_backup_content_must_match_original_digest_and_size(tmp_path):
    journal = make_journal(tmp_path)
    record = ready_record(journal)
    with pytest.raises(ReplaceJournalConflict, match="backup content"):
        journal.mark_backup_preserved(
            record.transaction_id,
            backup_identity=ORIGINAL,
            observed_old_sha256="0" * 64,
            observed_old_size_bytes=len(OLD),
            target_absence_confirmed=True,
        )
    assert journal.get(record.transaction_id).state is ReplaceState.READY


def test_stage_cleanup_requires_explicit_absence_confirmation(tmp_path):
    journal = make_journal(tmp_path)
    record = stage_record(journal)
    with pytest.raises(ValueError, match="Stage absence"):
        journal.mark_aborted(
            record.transaction_id,
            original_identity=ORIGINAL,
            observed_old_sha256=OLD_HASH,
            observed_old_size_bytes=len(OLD),
            stage_cleanup_identity=STAGE,
            stage_absence_confirmed=False,
        )
    assert journal.get(record.transaction_id).state is ReplaceState.STAGED


def test_corrupt_recovery_record_with_unrelated_backup_identity_fails_closed(tmp_path):
    journal = make_journal(tmp_path)
    record = backup_record(journal)
    db = sqlite3.connect(tmp_path / "state.sqlite3")
    db.execute(
        "UPDATE replace_transactions SET backup_file_id=? WHERE transaction_id=?",
        ("f" * 32, record.transaction_id),
    )
    db.commit()
    db.close()

    with pytest.raises(ReplaceJournalError, match="corrupt"):
        journal.get(record.transaction_id)


def test_stage_cleanup_pending_is_durable_and_recovery_candidate(tmp_path):
    journal = make_journal(tmp_path)
    record = ready_record(journal)
    pending = journal.mark_stage_cleanup_pending(
        record.transaction_id,
        stage_identity=STAGE,
    )
    assert pending.state is ReplaceState.STAGE_CLEANUP_PENDING
    assert pending.stage_identity == STAGE
    assert pending.backup_identity is None
    assert journal.list_recovery_candidates() == (pending,)


def test_restored_state_requires_original_content_and_both_names_absent(tmp_path):
    journal = make_journal(tmp_path)
    record = backup_record(journal)
    record = journal.mark_stage_cleanup_pending(
        record.transaction_id,
        stage_identity=STAGE,
    )
    with pytest.raises(ReplaceJournalConflict, match="exact original"):
        journal.mark_restored(
            record.transaction_id,
            restored_target_identity=STAGE,
            observed_old_sha256=OLD_HASH,
            observed_old_size_bytes=len(OLD),
            backup_absence_confirmed=True,
            stage_absence_confirmed=True,
        )
    with pytest.raises(ValueError, match="Both backup and stage absence"):
        journal.mark_restored(
            record.transaction_id,
            restored_target_identity=ORIGINAL,
            observed_old_sha256=OLD_HASH,
            observed_old_size_bytes=len(OLD),
            backup_absence_confirmed=True,
            stage_absence_confirmed=False,
        )
    restored = journal.mark_restored(
        record.transaction_id,
        restored_target_identity=ORIGINAL,
        observed_old_sha256=OLD_HASH,
        observed_old_size_bytes=len(OLD),
        backup_absence_confirmed=True,
        stage_absence_confirmed=True,
    )
    assert restored.state is ReplaceState.RESTORED
    assert restored.stage_identity is None
    assert restored.backup_identity is None
    assert journal.list_recovery_candidates() == ()


def test_stage_cleanup_pending_cannot_abort_while_backup_is_preserved(tmp_path):
    journal = make_journal(tmp_path)
    record = backup_record(journal)
    pending = journal.mark_stage_cleanup_pending(
        record.transaction_id,
        stage_identity=STAGE,
    )
    with pytest.raises(ReplaceJournalConflict, match="preserved backup"):
        journal.mark_aborted(
            pending.transaction_id,
            original_identity=ORIGINAL,
            observed_old_sha256=OLD_HASH,
            observed_old_size_bytes=len(OLD),
            stage_cleanup_identity=STAGE,
            stage_absence_confirmed=True,
        )


def test_backup_preserve_pending_records_intent_before_original_rename(tmp_path):
    journal = make_journal(tmp_path)
    record = ready_record(journal)
    pending = journal.mark_backup_preserve_pending(
        record.transaction_id,
        stage_identity=STAGE,
    )
    assert pending.state is ReplaceState.BACKUP_PRESERVE_PENDING
    assert pending.backup_identity is None
    assert pending.stage_identity == STAGE
    assert journal.list_recovery_candidates() == (pending,)


def test_backup_preserved_can_be_reconciled_from_pending_after_handle_rename(tmp_path):
    journal = make_journal(tmp_path)
    record = ready_record(journal)
    pending = journal.mark_backup_preserve_pending(
        record.transaction_id,
        stage_identity=STAGE,
    )
    preserved = journal.mark_backup_preserved(
        pending.transaction_id,
        backup_identity=ORIGINAL,
        observed_old_sha256=OLD_HASH,
        observed_old_size_bytes=len(OLD),
        target_absence_confirmed=True,
    )
    assert preserved.state is ReplaceState.BACKUP_PRESERVED
    assert preserved.backup_identity == ORIGINAL


def test_backup_preserve_pending_can_abort_after_exact_stage_cleanup(tmp_path):
    journal = make_journal(tmp_path)
    record = ready_record(journal)
    pending = journal.mark_backup_preserve_pending(
        record.transaction_id,
        stage_identity=STAGE,
    )
    pending = journal.mark_stage_cleanup_pending(
        pending.transaction_id,
        stage_identity=STAGE,
    )
    aborted = journal.mark_aborted(
        pending.transaction_id,
        original_identity=ORIGINAL,
        observed_old_sha256=OLD_HASH,
        observed_old_size_bytes=len(OLD),
        stage_cleanup_identity=STAGE,
        stage_absence_confirmed=True,
    )
    assert aborted.state is ReplaceState.ABORTED
