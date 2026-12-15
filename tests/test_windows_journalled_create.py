from __future__ import annotations

import hashlib
from pathlib import Path
import secrets
import sys

import pytest

from devbridge.create_journal import (
    CreateTransactionJournal,
    CreateTransactionState,
)
from devbridge.windows_native_fs_create import WindowsStagedFile
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain
from devbridge.windows_journalled_create import (
    WindowsJournalledCreateAdapter,
    WindowsJournalledCreateError,
)


pytestmark = pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows journalled create integration test.",
)


def prepare_transaction(
    workspace: Path,
    journal: CreateTransactionJournal,
    relative_path: str,
    content: bytes,
    *,
    parent_identity_chain: tuple[str, ...] | None = None,
):
    parts = tuple(relative_path.split("/"))
    with WindowsDirectoryChain.open_workspace_root(
        workspace,
        deny_delete_share=True,
    ) as parent:
        for component in parts[:-1]:
            parent.descend(component)
        chain = parent.identity_chain if parent_identity_chain is None else parent_identity_chain

    return journal.create(
        workspace="project",
        relative_path=relative_path,
        stage_name=".__devbridge_stage__" + secrets.token_hex(16),
        parent_identity_chain=chain,
        expected_sha256=hashlib.sha256(content).hexdigest(),
        expected_size_bytes=len(content),
    )


def build(tmp_path: Path, *, relative_path="src/new.py", content=b"print('ok')\n"):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "src").mkdir()
    journal = CreateTransactionJournal(tmp_path / "state" / "create.sqlite3")
    record = prepare_transaction(workspace, journal, relative_path, content)
    return workspace, journal, record, content


def test_journalled_create_publishes_only_after_ready_and_published_records(tmp_path: Path):
    workspace, journal, record, content = build(tmp_path)

    result = WindowsJournalledCreateAdapter().create(
        workspace,
        record.transaction_id,
        content,
        journal=journal,
    )

    final = journal.get(record.transaction_id)
    assert final.state is CreateTransactionState.PUBLISHED
    assert final.stage_identity is not None
    assert (workspace / "src" / "new.py").read_bytes() == content
    assert result.sha256 == hashlib.sha256(content).hexdigest()
    assert result.size_bytes == len(content)


def test_existing_target_is_never_overwritten_and_exact_stage_is_aborted(tmp_path: Path):
    workspace, journal, record, content = build(tmp_path)
    target = workspace / "src" / "new.py"
    target.write_bytes(b"keep the existing file")

    with pytest.raises(WindowsJournalledCreateError):
        WindowsJournalledCreateAdapter().create(
            workspace,
            record.transaction_id,
            content,
            journal=journal,
        )

    final = journal.get(record.transaction_id)
    assert final.state is CreateTransactionState.ABORTED
    assert target.read_bytes() == b"keep the existing file"
    assert not (workspace / "src" / record.stage_name).exists()


def test_failure_after_ready_uses_recovery_to_remove_only_exact_stage(
    tmp_path: Path,
    monkeypatch,
):
    workspace, journal, record, content = build(tmp_path)

    def fail_publish(self, parent, target_name):
        raise OSError("injected no-replace publication failure")

    monkeypatch.setattr(WindowsStagedFile, "publish_no_replace", fail_publish)

    with pytest.raises(WindowsJournalledCreateError):
        WindowsJournalledCreateAdapter().create(
            workspace,
            record.transaction_id,
            content,
            journal=journal,
        )

    final = journal.get(record.transaction_id)
    assert final.state is CreateTransactionState.ABORTED
    assert not (workspace / "src" / record.stage_name).exists()
    assert not (workspace / "src" / "new.py").exists()


def test_failure_before_stage_identity_binding_requires_manual_review(
    tmp_path: Path,
    monkeypatch,
):
    workspace, journal, record, content = build(tmp_path)

    def fail_stage_binding(*args, **kwargs):
        raise OSError("injected journal write failure")

    monkeypatch.setattr(journal, "mark_stage_created", fail_stage_binding)

    with pytest.raises(WindowsJournalledCreateError):
        WindowsJournalledCreateAdapter().create(
            workspace,
            record.transaction_id,
            content,
            journal=journal,
        )

    final = journal.get(record.transaction_id)
    assert final.state is CreateTransactionState.RECOVERY_REQUIRED
    assert (workspace / "src" / record.stage_name).exists()
    assert not (workspace / "src" / "new.py").exists()


def test_parent_identity_mismatch_stops_before_stage_creation(tmp_path: Path):
    workspace, journal, _record, content = build(tmp_path)
    actual = _record.parent_identity_chain
    volume, file_id = actual[-1].split(":", 1)
    replacement = ("0" if file_id[0] != "0" else "1") + file_id[1:]
    wrong_chain = actual[:-1] + (f"{volume}:{replacement}",)
    record = prepare_transaction(
        workspace,
        journal,
        "src/other.py",
        content,
        parent_identity_chain=wrong_chain,
    )

    with pytest.raises(WindowsJournalledCreateError):
        WindowsJournalledCreateAdapter().create(
            workspace,
            record.transaction_id,
            content,
            journal=journal,
        )

    final = journal.get(record.transaction_id)
    assert final.state is CreateTransactionState.RECOVERY_REQUIRED
    assert not (workspace / "src" / record.stage_name).exists()
    assert not (workspace / "src" / "other.py").exists()


def test_publication_commit_failure_is_reconciled_without_replaying_write(
    tmp_path: Path,
    monkeypatch,
):
    workspace, journal, record, content = build(tmp_path)
    original = journal.mark_published
    calls = 0

    def fail_once(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise OSError("injected journal commit failure after publication")
        return original(*args, **kwargs)

    monkeypatch.setattr(journal, "mark_published", fail_once)

    result = WindowsJournalledCreateAdapter().create(
        workspace,
        record.transaction_id,
        content,
        journal=journal,
    )

    assert calls == 2
    assert journal.get(record.transaction_id).state is CreateTransactionState.PUBLISHED
    assert (workspace / "src" / "new.py").read_bytes() == content
    assert result.sha256 == hashlib.sha256(content).hexdigest()
