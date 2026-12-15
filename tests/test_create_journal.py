from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

import devbridge.create_journal as journal_module
from devbridge.create_journal import (
    CreateFileIdentity,
    CreateJournalConflict,
    CreateJournalError,
    CreateTransactionJournal,
    CreateTransactionState,
    RecoveryReason,
)

PARENT_CHAIN = (
    "0000000000001234:" + "1" * 32,
    "0000000000001234:" + "2" * 32,
)
STAGE_IDENTITY = CreateFileIdentity(0x1234, "a" * 32)
CONTENT = "approved text سلام".encode("utf-8")
CONTENT_SHA256 = hashlib.sha256(CONTENT).hexdigest()
STAGE_NAME = ".__devbridge_stage__" + "b" * 32


def create_record(store: CreateTransactionJournal):
    return store.create(
        workspace="project",
        relative_path="src/new_file.py",
        stage_name=".__devbridge_stage__" + secrets.token_hex(16),
        parent_identity_chain=PARENT_CHAIN,
        expected_sha256=CONTENT_SHA256,
        expected_size_bytes=len(CONTENT),
    )


def stage_record(store: CreateTransactionJournal):
    record = create_record(store)
    return store.mark_stage_created(record.transaction_id, stage_identity=STAGE_IDENTITY)


def ready_record(store: CreateTransactionJournal):
    record = stage_record(store)
    return store.mark_ready(
        record.transaction_id,
        stage_identity=STAGE_IDENTITY,
        observed_sha256=CONTENT_SHA256,
        observed_size_bytes=len(CONTENT),
    )


def test_create_persists_intent_before_stage_and_never_stores_content(tmp_path: Path):
    store = CreateTransactionJournal(tmp_path / "state" / "create.sqlite3")
    record = create_record(store)

    assert record.state is CreateTransactionState.PREPARING
    assert record.workspace == "project"
    assert record.relative_path == "src/new_file.py"
    assert record.parent_path == "src"
    assert record.target_name == "new_file.py"
    assert record.stage_identity is None
    assert record.parent_identity_chain == PARENT_CHAIN
    assert record.expected_sha256 == CONTENT_SHA256
    assert record.expected_size_bytes == len(CONTENT)
    events = store.audit_events(record.transaction_id)
    assert [item["event"] for item in events] == ["created"]
    assert "approved text" not in repr(events)
    assert "سلام" not in repr(events)


@pytest.mark.parametrize(
    "volume_serial",
    [0x7FFFFFFFFFFFFFFF, 0x8000000000000000, 0xFFFFFFFFFFFFFFFF],
)
def test_unsigned_volume_serial_round_trips_through_sqlite(tmp_path: Path, volume_serial: int):
    volume_token = f"{volume_serial:016x}"
    parent_chain = (
        volume_token + ":" + "1" * 32,
        volume_token + ":" + "2" * 32,
    )
    store = CreateTransactionJournal(tmp_path / f"volume-{volume_token}.sqlite3")
    record = store.create(
        workspace="project",
        relative_path="new.txt",
        stage_name=".__devbridge_stage__" + secrets.token_hex(16),
        parent_identity_chain=parent_chain,
        expected_sha256=CONTENT_SHA256,
        expected_size_bytes=len(CONTENT),
    )
    expected = CreateFileIdentity(volume_serial, "a" * 32)

    staged = store.mark_stage_created(record.transaction_id, stage_identity=expected)
    reloaded = store.get(record.transaction_id)

    assert staged.stage_identity == expected
    assert reloaded.stage_identity == expected


def test_stage_identity_is_bound_and_audited(tmp_path: Path):
    store = CreateTransactionJournal(tmp_path / "create.sqlite3")
    record = stage_record(store)

    assert record.state is CreateTransactionState.STAGED
    assert record.stage_identity == STAGE_IDENTITY
    assert [event["event"] for event in store.audit_events(record.transaction_id)] == [
        "created",
        "stage_identity_recorded",
    ]


def test_ready_requires_exact_handle_identity_digest_and_size(tmp_path: Path):
    store = CreateTransactionJournal(tmp_path / "create.sqlite3")
    staged = stage_record(store)

    with pytest.raises(CreateJournalConflict, match="identity"):
        store.mark_ready(
            staged.transaction_id,
            stage_identity=CreateFileIdentity(0x1234, "c" * 32),
            observed_sha256=CONTENT_SHA256,
            observed_size_bytes=len(CONTENT),
        )
    with pytest.raises(CreateJournalConflict, match="digest or size"):
        store.mark_ready(
            staged.transaction_id,
            stage_identity=STAGE_IDENTITY,
            observed_sha256="0" * 64,
            observed_size_bytes=len(CONTENT),
        )
    with pytest.raises(CreateJournalConflict, match="digest or size"):
        store.mark_ready(
            staged.transaction_id,
            stage_identity=STAGE_IDENTITY,
            observed_sha256=CONTENT_SHA256,
            observed_size_bytes=len(CONTENT) + 1,
        )

    ready = store.mark_ready(
        staged.transaction_id,
        stage_identity=STAGE_IDENTITY,
        observed_sha256=CONTENT_SHA256,
        observed_size_bytes=len(CONTENT),
    )
    assert ready.state is CreateTransactionState.READY


def test_published_requires_ready_and_exact_target_handle_identity(tmp_path: Path):
    store = CreateTransactionJournal(tmp_path / "create.sqlite3")
    staged = stage_record(store)
    with pytest.raises(CreateJournalConflict, match="Only a READY"):
        store.mark_published(staged.transaction_id, published_identity=STAGE_IDENTITY)

    ready = store.mark_ready(
        staged.transaction_id,
        stage_identity=STAGE_IDENTITY,
        observed_sha256=CONTENT_SHA256,
        observed_size_bytes=len(CONTENT),
    )
    with pytest.raises(CreateJournalConflict, match="does not match"):
        store.mark_published(
            ready.transaction_id,
            published_identity=CreateFileIdentity(0x1234, "c" * 32),
        )
    published = store.mark_published(
        ready.transaction_id,
        published_identity=STAGE_IDENTITY,
    )
    assert published.state is CreateTransactionState.PUBLISHED


def test_recovery_required_is_a_fail_closed_terminal_checkpoint(tmp_path: Path):
    store = CreateTransactionJournal(tmp_path / "create.sqlite3")
    record = create_record(store)
    reviewed = store.mark_recovery_required(
        record.transaction_id,
        reason=RecoveryReason.UNKNOWN_STAGE_IDENTITY,
    )
    assert reviewed.state is CreateTransactionState.RECOVERY_REQUIRED
    assert reviewed.recovery_reason == RecoveryReason.UNKNOWN_STAGE_IDENTITY.value
    with pytest.raises(CreateJournalConflict):
        store.mark_aborted_before_stage(record.transaction_id, stage_confirmed_absent=True)
    with pytest.raises(CreateJournalConflict):
        store.mark_recovery_required(
            record.transaction_id,
            reason=RecoveryReason.OPERATOR_INTERVENTION,
        )


def test_preparing_can_be_aborted_only_after_explicit_absence_confirmation(tmp_path: Path):
    store = CreateTransactionJournal(tmp_path / "create.sqlite3")
    record = create_record(store)
    with pytest.raises(ValueError):
        store.mark_aborted_before_stage(record.transaction_id, stage_confirmed_absent=False)
    aborted = store.mark_aborted_before_stage(record.transaction_id, stage_confirmed_absent=True)
    assert aborted.state is CreateTransactionState.ABORTED


def test_stage_can_be_aborted_only_after_exact_identity_cleanup(tmp_path: Path):
    store = CreateTransactionJournal(tmp_path / "create.sqlite3")
    staged = stage_record(store)
    with pytest.raises(CreateJournalConflict, match="exact staged file"):
        store.mark_aborted_after_cleanup(
            staged.transaction_id,
            cleanup_identity=CreateFileIdentity(0x1234, "c" * 32),
            target_identity=None,
            target_absence_confirmed=True,
        )
    aborted = store.mark_aborted_after_cleanup(
        staged.transaction_id,
        cleanup_identity=STAGE_IDENTITY,
        target_identity=None,
        target_absence_confirmed=True,
    )
    assert aborted.state is CreateTransactionState.ABORTED


@pytest.mark.parametrize(
    ("path", "stage_name", "chain", "digest", "size"),
    [
        ("../escape.txt", STAGE_NAME, PARENT_CHAIN, CONTENT_SHA256, len(CONTENT)),
        ("/absolute.txt", STAGE_NAME, PARENT_CHAIN, CONTENT_SHA256, len(CONTENT)),
        ("src\\file.txt", STAGE_NAME, PARENT_CHAIN, CONTENT_SHA256, len(CONTENT)),
        ("src//file.txt", STAGE_NAME, PARENT_CHAIN, CONTENT_SHA256, len(CONTENT)),
        ("src/file.txt:stream", STAGE_NAME, PARENT_CHAIN, CONTENT_SHA256, len(CONTENT)),
        ("src/CON.txt", STAGE_NAME, PARENT_CHAIN, CONTENT_SHA256, len(CONTENT)),
        ("src/file.txt", "temporary.tmp", PARENT_CHAIN, CONTENT_SHA256, len(CONTENT)),
        ("src/file.txt", STAGE_NAME, ("invalid-identity",), CONTENT_SHA256, len(CONTENT)),
        ("src/file.txt", STAGE_NAME, PARENT_CHAIN, "not-a-sha", len(CONTENT)),
        ("src/file.txt", STAGE_NAME, PARENT_CHAIN, CONTENT_SHA256, -1),
        ("src/file.txt", STAGE_NAME, PARENT_CHAIN, CONTENT_SHA256, 8193),
    ],
)
def test_rejects_unsafe_or_invalid_create_intent(
    tmp_path, path, stage_name, chain, digest, size
):
    store = CreateTransactionJournal(tmp_path / "create.sqlite3")
    with pytest.raises(ValueError):
        store.create(
            workspace="project",
            relative_path=path,
            stage_name=stage_name,
            parent_identity_chain=chain,
            expected_sha256=digest,
            expected_size_bytes=size,
        )


def test_rejects_symlink_database(tmp_path: Path):
    if os.name == "nt":
        pytest.skip("Symlink creation requires Windows developer mode or elevated privileges.")
    actual = tmp_path / "actual.sqlite3"
    actual.write_bytes(b"")
    alias = tmp_path / "alias.sqlite3"
    alias.symlink_to(actual)
    with pytest.raises(CreateJournalError, match="symbolic link"):
        CreateTransactionJournal(alias)


def test_corrupt_database_fails_closed(tmp_path: Path):
    database = tmp_path / "create.sqlite3"
    database.write_bytes(b"not a database")
    with pytest.raises(CreateJournalError):
        CreateTransactionJournal(database)


def test_unknown_schema_version_fails_closed(tmp_path: Path):
    database = tmp_path / "create.sqlite3"
    connection = sqlite3.connect(database)
    connection.execute("PRAGMA user_version = 99")
    connection.close()
    with pytest.raises(CreateJournalError, match="schema version"):
        CreateTransactionJournal(database)


def test_restart_does_not_auto_replay_or_change_incomplete_records(tmp_path: Path):
    database = tmp_path / "create.sqlite3"
    first = CreateTransactionJournal(database)
    preparing = create_record(first)
    staged = stage_record(first)
    ready = ready_record(first)

    restarted = CreateTransactionJournal(database)
    candidates = restarted.list_recovery_candidates()
    states = {item.transaction_id: item.state for item in candidates}

    assert states[preparing.transaction_id] is CreateTransactionState.PREPARING
    assert states[staged.transaction_id] is CreateTransactionState.STAGED
    assert states[ready.transaction_id] is CreateTransactionState.READY
    assert restarted.get(ready.transaction_id).state is CreateTransactionState.READY


def test_terminal_published_and_aborted_records_are_not_recovery_candidates(tmp_path: Path):
    store = CreateTransactionJournal(tmp_path / "create.sqlite3")
    ready = ready_record(store)
    store.mark_published(ready.transaction_id, published_identity=STAGE_IDENTITY)
    preparing = create_record(store)
    store.mark_aborted_before_stage(preparing.transaction_id, stage_confirmed_absent=True)

    assert store.list_recovery_candidates() == ()


def test_active_and_total_journal_limits_are_enforced(tmp_path: Path, monkeypatch):
    store = CreateTransactionJournal(tmp_path / "create.sqlite3")
    monkeypatch.setattr(journal_module, "MAX_ACTIVE_TRANSACTIONS", 1)
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_RECORDS", 2)
    first = create_record(store)
    with pytest.raises(CreateJournalConflict, match="unresolved"):
        store.create(
            workspace="project",
            relative_path="src/second.py",
            stage_name=".__devbridge_stage__" + "c" * 32,
            parent_identity_chain=PARENT_CHAIN,
            expected_sha256=CONTENT_SHA256,
            expected_size_bytes=len(CONTENT),
        )

    store.mark_aborted_before_stage(first.transaction_id, stage_confirmed_absent=True)
    second = store.create(
        workspace="project",
        relative_path="src/second.py",
        stage_name=".__devbridge_stage__" + "c" * 32,
        parent_identity_chain=PARENT_CHAIN,
        expected_sha256=CONTENT_SHA256,
        expected_size_bytes=len(CONTENT),
    )
    store.mark_aborted_before_stage(second.transaction_id, stage_confirmed_absent=True)
    with pytest.raises(CreateJournalConflict, match="capacity"):
        store.create(
            workspace="project",
            relative_path="src/third.py",
            stage_name=".__devbridge_stage__" + "d" * 32,
            parent_identity_chain=PARENT_CHAIN,
            expected_sha256=CONTENT_SHA256,
            expected_size_bytes=len(CONTENT),
        )


def test_only_one_concurrent_stage_identity_transition_wins(tmp_path: Path):
    store = CreateTransactionJournal(tmp_path / "create.sqlite3")
    record = create_record(store)

    def attempt():
        try:
            store.mark_stage_created(record.transaction_id, stage_identity=STAGE_IDENTITY)
            return "success"
        except CreateJournalConflict:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: attempt(), range(2)))

    assert sorted(outcomes) == ["conflict", "success"]
    assert store.get(record.transaction_id).state is CreateTransactionState.STAGED


def test_corrupt_row_fails_closed_on_read(tmp_path: Path):
    database = tmp_path / "create.sqlite3"
    store = CreateTransactionJournal(database)
    record = create_record(store)
    connection = sqlite3.connect(database)
    connection.execute(
        "UPDATE create_transactions SET state = ? WHERE transaction_id = ?",
        ("unknown_state", record.transaction_id),
    )
    connection.commit()
    connection.close()

    with pytest.raises(CreateJournalError, match="corrupt"):
        store.get(record.transaction_id)


def test_parent_identity_chain_is_immutable_across_transitions(tmp_path: Path):
    store = CreateTransactionJournal(tmp_path / "create.sqlite3")
    record = create_record(store)
    store.mark_stage_created(record.transaction_id, stage_identity=STAGE_IDENTITY)
    loaded = store.get(record.transaction_id)

    assert loaded.parent_identity_chain == PARENT_CHAIN
    with pytest.raises((AttributeError, TypeError)):
        loaded.parent_identity_chain[0] = "changed"


def test_stage_identity_must_be_on_the_same_volume_as_parent_chain(tmp_path):
    store = CreateTransactionJournal(tmp_path / "create.sqlite3")
    record = create_record(store)

    with pytest.raises(CreateJournalConflict, match="not on the parent directory volume"):
        store.mark_stage_created(
            record.transaction_id,
            stage_identity=CreateFileIdentity(0x9999, "a" * 32),
        )

    assert store.get(record.transaction_id).state is CreateTransactionState.PREPARING


def test_aborted_after_cleanup_refuses_if_target_is_still_same_file(tmp_path):
    store = CreateTransactionJournal(tmp_path / "create.sqlite3")
    staged = stage_record(store)

    with pytest.raises(CreateJournalConflict, match="target still identifies"):
        store.mark_aborted_after_cleanup(
            staged.transaction_id,
            cleanup_identity=STAGE_IDENTITY,
            target_identity=STAGE_IDENTITY,
        )

    assert store.get(staged.transaction_id).state is CreateTransactionState.STAGED


def test_parent_identity_chain_cannot_span_multiple_volumes(tmp_path):
    store = CreateTransactionJournal(tmp_path / "create.sqlite3")
    mixed = (PARENT_CHAIN[0], "0000000000009999:" + "3" * 32)

    with pytest.raises(ValueError, match="one local volume"):
        store.create(
            workspace="project",
            relative_path="src/other.py",
            stage_name=".__devbridge_stage__" + "e" * 32,
            parent_identity_chain=mixed,
            expected_sha256=CONTENT_SHA256,
            expected_size_bytes=len(CONTENT),
        )


def test_aborted_after_cleanup_requires_confirmed_target_absence(tmp_path):
    store = CreateTransactionJournal(tmp_path / "create.sqlite3")
    staged = stage_record(store)

    with pytest.raises(ValueError, match="absence confirmation"):
        store.mark_aborted_after_cleanup(
            staged.transaction_id,
            cleanup_identity=STAGE_IDENTITY,
            target_identity=None,
        )

    assert store.get(staged.transaction_id).state is CreateTransactionState.STAGED
