from __future__ import annotations

import hashlib

import pytest

from devbridge.create_journal import (
    CreateFileIdentity,
    CreateJournalConflict,
    CreateTransactionJournal,
    CreateTransactionState,
)
from devbridge.create_recovery import (
    FileObservation,
    ObservationCompleteness,
    RecoveryAction,
    classify_create_recovery,
)

PARENT_CHAIN = (
    "0000000000001234:" + "1" * 32,
    "0000000000001234:" + "2" * 32,
)
STAGE_IDENTITY = CreateFileIdentity(0x1234, "a" * 32)
OTHER_IDENTITY = CreateFileIdentity(0x1234, "c" * 32)
CONTENT = b"persisted file body"
DIGEST = hashlib.sha256(CONTENT).hexdigest()
STAGE_NAME = ".__devbridge_stage__" + "b" * 32


def make_transaction(tmp_path, state: CreateTransactionState):
    journal = CreateTransactionJournal(tmp_path / "create.sqlite3")
    record = journal.create(
        workspace="project",
        relative_path="src/created.py",
        stage_name=STAGE_NAME,
        parent_identity_chain=PARENT_CHAIN,
        expected_sha256=DIGEST,
        expected_size_bytes=len(CONTENT),
    )
    if state in (
        CreateTransactionState.STAGED,
        CreateTransactionState.READY,
        CreateTransactionState.PUBLISHED,
        CreateTransactionState.RECOVERY_REQUIRED,
    ):
        record = journal.mark_stage_created(record.transaction_id, stage_identity=STAGE_IDENTITY)
    if state in (
        CreateTransactionState.READY,
        CreateTransactionState.PUBLISHED,
    ):
        record = journal.mark_ready(
            record.transaction_id,
            stage_identity=STAGE_IDENTITY,
            observed_sha256=DIGEST,
            observed_size_bytes=len(CONTENT),
        )
    if state is CreateTransactionState.PUBLISHED:
        record = journal.mark_published(
            record.transaction_id,
            published_identity=STAGE_IDENTITY,
        )
    if state is CreateTransactionState.RECOVERY_REQUIRED:
        from devbridge.create_journal import RecoveryReason
        record = journal.mark_recovery_required(
            record.transaction_id,
            reason=RecoveryReason.OPERATOR_INTERVENTION,
        )
    if state is CreateTransactionState.ABORTED:
        record = journal.mark_aborted_before_stage(
            record.transaction_id,
            stage_confirmed_absent=True,
        )
    return record


def observed(
    identity=STAGE_IDENTITY,
    *,
    links=1,
    reparse=False,
    directory=False,
    content_sha256=DIGEST,
    content_size_bytes=len(CONTENT),
):
    return FileObservation(
        identity,
        links,
        reparse,
        directory,
        content_sha256,
        content_size_bytes,
    )


def classify(
    record,
    *,
    parent=PARENT_CHAIN,
    stage=None,
    target=None,
    completeness=ObservationCompleteness.COMPLETE,
):
    return classify_create_recovery(
        record,
        observed_parent_identity_chain=parent,
        stage=stage,
        target=target,
        observation_completeness=completeness,
    )


def test_preparing_without_stage_requires_review_because_identity_was_never_recorded(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.PREPARING)
    external_target = observed(OTHER_IDENTITY)
    decision = classify(record, stage=None, target=external_target)

    assert decision.action is RecoveryAction.MANUAL_REVIEW
    assert "no file identity was recorded" in decision.reason


def test_preparing_with_unknown_stage_requires_review_and_never_deletes(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.PREPARING)
    decision = classify(record, stage=observed(), target=None)

    assert decision.action is RecoveryAction.MANUAL_REVIEW
    assert decision.expected_stage_identity is None


def test_staged_with_exact_stage_allows_only_exact_handle_cleanup(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.STAGED)
    decision = classify(record, stage=observed(), target=None)

    assert decision.action is RecoveryAction.REMOVE_EXACT_STAGE
    assert decision.expected_stage_identity == STAGE_IDENTITY


def test_staged_without_stage_requires_review_because_object_may_have_moved(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.STAGED)
    decision = classify(record, stage=None, target=observed(OTHER_IDENTITY))

    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_staged_target_matching_stage_is_an_impossible_state_and_requires_review(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.STAGED)
    decision = classify(record, stage=None, target=observed())

    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_staged_name_substitution_requires_review(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.STAGED)
    decision = classify(record, stage=observed(OTHER_IDENTITY), target=None)

    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_ready_with_target_matching_exact_identity_marks_published_without_replay(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.READY)
    decision = classify(record, stage=None, target=observed())

    assert decision.action is RecoveryAction.MARK_PUBLISHED


def test_ready_target_identity_with_changed_content_requires_review(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.READY)
    decision = classify(
        record,
        stage=None,
        target=observed(content_sha256="0" * 64),
    )

    assert decision.action is RecoveryAction.MANUAL_REVIEW
    assert "content digest or size differs" in decision.reason


def test_ready_stage_identity_with_changed_content_requires_review(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.READY)
    decision = classify(
        record,
        stage=observed(content_size_bytes=len(CONTENT) + 1),
        target=None,
    )

    assert decision.action is RecoveryAction.MANUAL_REVIEW
    assert "content digest or size differs" in decision.reason


def test_ready_with_exact_stage_but_no_matching_target_allows_exact_handle_cleanup(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.READY)
    decision = classify(record, stage=observed(), target=observed(OTHER_IDENTITY))

    assert decision.action is RecoveryAction.REMOVE_EXACT_STAGE


def test_ready_with_both_names_identifying_same_object_requires_review(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.READY)
    decision = classify(record, stage=observed(), target=observed())

    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_ready_with_missing_stage_and_unrelated_target_requires_review(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.READY)
    decision = classify(record, stage=None, target=observed(OTHER_IDENTITY))

    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_ready_with_stage_name_substitution_requires_review(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.READY)
    decision = classify(record, stage=observed(OTHER_IDENTITY), target=None)

    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_published_with_same_target_is_kept_and_never_repeated(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.PUBLISHED)
    decision = classify(record, stage=None, target=observed())

    assert decision.action is RecoveryAction.KEEP_PUBLISHED


@pytest.mark.parametrize(
    ("stage", "target"),
    [
        (None, None),
        (observed(OTHER_IDENTITY), observed()),
        (observed(), observed(OTHER_IDENTITY)),
        (observed(), None),
    ],
)
def test_published_mismatch_requires_review(tmp_path, stage, target):
    record = make_transaction(tmp_path, CreateTransactionState.PUBLISHED)
    decision = classify(record, stage=stage, target=target)

    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_changed_parent_identity_chain_always_requires_review(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.READY)
    changed = (PARENT_CHAIN[0], "0000000000001234:" + "9" * 32)
    decision = classify(record, parent=changed, stage=observed(), target=None)

    assert decision.action is RecoveryAction.MANUAL_REVIEW


@pytest.mark.parametrize(
    "unsafe",
    [
        observed(links=2),
        observed(reparse=True),
        observed(directory=True),
    ],
)
def test_unsafe_or_hardlinked_observation_requires_review(tmp_path, unsafe):
    record = make_transaction(tmp_path, CreateTransactionState.READY)
    decision = classify(record, stage=unsafe, target=None)

    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_recovery_required_state_never_auto_resolves(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.RECOVERY_REQUIRED)
    decision = classify(record, stage=observed(), target=None)

    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_aborted_state_requires_no_further_action(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.ABORTED)
    decision = classify(record, stage=None, target=None)

    assert decision.action is RecoveryAction.NO_ACTION


def test_invalid_observation_types_fail_at_construction():
    with pytest.raises((TypeError, ValueError)):
        FileObservation(identity=object(), link_count=1)
    with pytest.raises(ValueError):
        FileObservation(identity=STAGE_IDENTITY, link_count=0)


def test_ready_target_match_with_unexpected_stage_name_requires_review(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.READY)
    decision = classify(record, stage=observed(OTHER_IDENTITY), target=observed())

    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_published_target_with_unexpected_stage_name_requires_review(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.PUBLISHED)
    decision = classify(record, stage=observed(OTHER_IDENTITY), target=observed())

    assert decision.action is RecoveryAction.MANUAL_REVIEW


def test_incomplete_handle_observation_never_means_absent(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.PREPARING)
    decision = classify(
        record,
        stage=None,
        target=None,
        completeness=ObservationCompleteness.INCOMPLETE,
    )

    assert decision.action is RecoveryAction.MANUAL_REVIEW
    assert "absence is not established" in decision.reason


def test_file_observation_requires_digest_and_size_as_a_pair():
    with pytest.raises(ValueError):
        FileObservation(
            identity=STAGE_IDENTITY,
            link_count=1,
            content_sha256=DIGEST,
        )
    with pytest.raises(ValueError):
        FileObservation(
            identity=STAGE_IDENTITY,
            link_count=1,
            content_sha256="invalid",
            content_size_bytes=len(CONTENT),
        )


def test_delete_pending_observation_requires_manual_review(tmp_path):
    record = make_transaction(tmp_path, CreateTransactionState.STAGED)
    observation = FileObservation(
        identity=STAGE_IDENTITY,
        link_count=1,
        delete_pending=True,
    )
    decision = classify(record, stage=observation, target=None)

    assert decision.action is RecoveryAction.MANUAL_REVIEW
