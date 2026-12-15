from pathlib import Path
import hashlib
import sqlite3

import pytest

import devbridge.create_journal as journal_module

from devbridge.create_journal import (
    CreateJournalError,
    CreateTransactionJournal,
    CreateTransactionState,
)


class Clock:
    def __init__(self):
        self.value = 1_800_000_000.0

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += seconds


def begin(journal):
    return journal.begin(
        workspace="project",
        parent_identity_chain=("volume:1", "file:parent"),
        stage_name=".__devbridge_stage__0123456789abcdef0123456789abcdef",
        target_name="new.txt",
        content=b"approved content",
    )


def test_begin_persists_intent_before_any_stage_identity(tmp_path: Path):
    journal = CreateTransactionJournal(tmp_path / "state" / "create.sqlite3")
    record = begin(journal)

    assert record.state is CreateTransactionState.PREPARED
    assert record.stage_identity is None
    assert record.parent_identity_chain == ("volume:1", "file:parent")
    assert record.content_sha256 == hashlib.sha256(b"approved content").hexdigest()
    assert record.content_size == len(b"approved content")
    assert [event["event"] for event in journal.events(record.transaction_id)] == ["prepared"]


def test_stage_identity_and_publish_require_exact_state_and_identity(tmp_path: Path):
    journal = CreateTransactionJournal(tmp_path / "create.sqlite3")
    record = begin(journal)

    identified = journal.record_stage_identity(record.transaction_id, "volume:1:file:42")
    assert identified.state is CreateTransactionState.STAGE_IDENTIFIED
    assert identified.stage_identity == "volume:1:file:42"

    with pytest.raises(CreateJournalError):
        journal.mark_published(record.transaction_id, "volume:1:file:43")

    published = journal.mark_published(record.transaction_id, "volume:1:file:42")
    assert published.state is CreateTransactionState.PUBLISHED
    assert journal.recovery_candidates() == []


def test_rejects_out_of_order_replay_and_unknown_transactions(tmp_path: Path):
    journal = CreateTransactionJournal(tmp_path / "create.sqlite3")
    record = begin(journal)

    with pytest.raises(CreateJournalError):
        journal.mark_published(record.transaction_id, "volume:1:file:42")
    with pytest.raises(CreateJournalError):
        journal.record_stage_identity("not-a-transaction", "volume:1:file:42")


def test_restart_marks_unfinished_intent_for_reconciliation_without_replaying(tmp_path: Path):
    path = tmp_path / "create.sqlite3"
    first = CreateTransactionJournal(path)
    prepared = begin(first)
    identified = first.record_stage_identity(prepared.transaction_id, "volume:1:file:42")

    restarted = CreateTransactionJournal(path)
    candidates = restarted.recovery_candidates()

    assert len(candidates) == 1
    assert candidates[0].transaction_id == identified.transaction_id
    assert candidates[0].state is CreateTransactionState.RECOVERY_REQUIRED
    assert candidates[0].stage_identity == "volume:1:file:42"
    assert [event["event"] for event in restarted.events(prepared.transaction_id)] == [
        "prepared", "stage_identified", "recovery_required"
    ]


def test_restart_preserves_published_transaction_as_terminal(tmp_path: Path):
    path = tmp_path / "create.sqlite3"
    journal = CreateTransactionJournal(path)
    record = begin(journal)
    journal.record_stage_identity(record.transaction_id, "volume:1:file:42")
    journal.mark_published(record.transaction_id, "volume:1:file:42")

    restarted = CreateTransactionJournal(path)

    assert restarted.get(record.transaction_id).state is CreateTransactionState.PUBLISHED
    assert restarted.recovery_candidates() == []


@pytest.mark.parametrize(
    ("stage_name", "target_name"),
    [
        ("arbitrary.tmp", "ok.txt"),
        (".__devbridge_stage__0123456789abcdef0123456789abcdef", "../escape.txt"),
        (".__devbridge_stage__0123456789abcdef0123456789abcdef", "CON.txt"),
        (".__devbridge_stage__0123456789abcdef0123456789abcdef", "folder/file.txt"),
        (".__devbridge_stage__0123456789abcdef0123456789abcdef", "trailing."),
    ],
)
def test_rejects_unsafe_names_before_persisting(tmp_path: Path, stage_name, target_name):
    journal = CreateTransactionJournal(tmp_path / "create.sqlite3")
    with pytest.raises(ValueError):
        journal.begin(
            workspace="project",
            parent_identity_chain=("volume:1",),
            stage_name=stage_name,
            target_name=target_name,
            content=b"approved content",
        )


def test_rejects_empty_or_unbounded_parent_identity_chain(tmp_path: Path):
    journal = CreateTransactionJournal(tmp_path / "create.sqlite3")
    with pytest.raises(ValueError):
        journal.begin(
            workspace="project",
            parent_identity_chain=(),
            stage_name=".__devbridge_stage__0123456789abcdef0123456789abcdef",
            target_name="new.txt",
            content=b"approved content",
        )



def test_duplicate_stage_name_is_rejected_without_reusing_transaction(tmp_path: Path):
    journal = CreateTransactionJournal(tmp_path / "create.sqlite3")
    first = begin(journal)

    with pytest.raises(CreateJournalError):
        journal.begin(
            workspace="project",
            parent_identity_chain=("volume:1", "file:parent"),
            stage_name=first.stage_name,
            target_name="another.txt",
            content=b"another approved content",
        )


def test_unsupported_schema_fails_closed(tmp_path: Path):
    path = tmp_path / "create.sqlite3"
    connection = sqlite3.connect(path)
    connection.execute("PRAGMA user_version = 99")
    connection.close()

    with pytest.raises(CreateJournalError):
        CreateTransactionJournal(path)


def test_lifetime_record_limit_fails_closed(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(journal_module, "MAX_TOTAL_TRANSACTIONS", 1)
    journal = CreateTransactionJournal(tmp_path / "create.sqlite3")
    begin(journal)

    with pytest.raises(CreateJournalError):
        journal.begin(
            workspace="project",
            parent_identity_chain=("volume:1", "file:parent"),
            stage_name=".__devbridge_stage__fedcba9876543210fedcba9876543210",
            target_name="second.txt",
            content=b"second approved content",
        )


@pytest.mark.parametrize("content", [b"\xff", b"text\x00binary", b"x" * (8 * 1024 + 1)])
def test_rejects_invalid_or_oversized_content(tmp_path: Path, content: bytes):
    journal = CreateTransactionJournal(tmp_path / "create.sqlite3")
    with pytest.raises(ValueError):
        journal.begin(
            workspace="project",
            parent_identity_chain=("volume:1",),
            stage_name=".__devbridge_stage__0123456789abcdef0123456789abcdef",
            target_name="new.txt",
            content=content,
        )


def test_corrupt_content_binding_fails_closed_on_read(tmp_path: Path):
    path = tmp_path / "create.sqlite3"
    journal = CreateTransactionJournal(path)
    record = begin(journal)

    connection = sqlite3.connect(path)
    connection.execute(
        "UPDATE create_transactions SET content_sha256 = ? WHERE transaction_id = ?",
        ("not-a-sha256", record.transaction_id),
    )
    connection.commit()
    connection.close()

    with pytest.raises(CreateJournalError):
        journal.get(record.transaction_id)
