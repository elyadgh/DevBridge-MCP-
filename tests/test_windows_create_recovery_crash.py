from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from devbridge.create_journal import (
    CreateTransactionJournal,
    CreateTransactionState,
)
from devbridge.create_recovery import RecoveryAction
from devbridge.windows_native_fs_recovery import WindowsCreateRecoveryExecutor


pytestmark = pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows subprocess crash-injection integration test.",
)

WORKER = Path(__file__).parent / "helpers" / "create_recovery_crash_worker.py"
EXPECTED_EXIT = 73


def _crash_at(tmp_path: Path, scenario: str):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    database = tmp_path / "state" / "create.sqlite3"
    metadata = tmp_path / "crash-metadata.json"
    repository_root = Path(__file__).resolve().parents[1]
    environment = os.environ.copy()
    source_root = str(repository_root / "src")
    existing_pythonpath = environment.get("PYTHONPATH")
    environment["PYTHONPATH"] = (
        source_root
        if not existing_pythonpath
        else source_root + os.pathsep + existing_pythonpath
    )

    completed = subprocess.run(
        [
            sys.executable,
            str(WORKER),
            scenario,
            str(workspace),
            str(database),
            str(metadata),
        ],
        cwd=repository_root,
        env=environment,
        capture_output=True,
        timeout=45,
        check=False,
    )
    assert completed.returncode == EXPECTED_EXIT, (
        f"crash worker did not reach {scenario!r}: "
        f"returncode={completed.returncode}, "
        f"stdout={completed.stdout[-2000:]!r}, stderr={completed.stderr[-4000:]!r}"
    )
    details = json.loads(metadata.read_text(encoding="utf-8"))
    journal = CreateTransactionJournal(database)
    return workspace, journal, details


def _recover(workspace: Path, journal: CreateTransactionJournal, transaction_id: str):
    return WindowsCreateRecoveryExecutor().recover(
        journal,
        transaction_id,
        workspace_root=workspace,
    )


def test_crash_after_preparing_never_guesses_that_stage_is_absent(tmp_path: Path):
    workspace, journal, details = _crash_at(tmp_path, "preparing")

    result = _recover(workspace, journal, details["transaction_id"])

    assert result.action is RecoveryAction.MANUAL_REVIEW
    assert result.resulting_state is CreateTransactionState.RECOVERY_REQUIRED
    assert not (workspace / details["stage_name"]).exists()
    assert not (workspace / "created.txt").exists()


def test_crash_after_stage_create_before_identity_binding_preserves_unknown_stage(tmp_path: Path):
    workspace, journal, details = _crash_at(tmp_path, "unknown_stage_identity")

    result = _recover(workspace, journal, details["transaction_id"])

    assert result.action is RecoveryAction.MANUAL_REVIEW
    assert result.resulting_state is CreateTransactionState.RECOVERY_REQUIRED
    assert (workspace / details["stage_name"]).read_bytes() == "crash recovery سلام".encode("utf-8")
    assert not (workspace / "created.txt").exists()


@pytest.mark.parametrize("scenario", ["staged", "ready"])
def test_crash_with_exact_stage_identity_allows_only_verified_stage_cleanup(
    tmp_path: Path,
    scenario: str,
):
    workspace, journal, details = _crash_at(tmp_path, scenario)

    result = _recover(workspace, journal, details["transaction_id"])

    assert result.action is RecoveryAction.REMOVE_EXACT_STAGE
    assert result.resulting_state is CreateTransactionState.ABORTED
    assert not (workspace / details["stage_name"]).exists()
    assert not (workspace / "created.txt").exists()


def test_crash_after_publish_before_journal_commit_reconciles_without_replaying_write(
    tmp_path: Path,
):
    workspace, journal, details = _crash_at(tmp_path, "published_unrecorded")

    result = _recover(workspace, journal, details["transaction_id"])

    assert result.action is RecoveryAction.MARK_PUBLISHED
    assert result.resulting_state is CreateTransactionState.PUBLISHED
    assert (workspace / "created.txt").read_bytes() == "crash recovery سلام".encode("utf-8")
    assert not (workspace / details["stage_name"]).exists()


def test_crash_after_published_record_is_idempotently_kept(tmp_path: Path):
    workspace, journal, details = _crash_at(tmp_path, "published")
    target = workspace / "created.txt"
    target.write_bytes(b"legitimate post-publication edit")

    result = _recover(workspace, journal, details["transaction_id"])

    assert result.action is RecoveryAction.KEEP_PUBLISHED
    assert result.resulting_state is CreateTransactionState.PUBLISHED
    assert target.read_bytes() == b"legitimate post-publication edit"


def test_crash_after_exact_delete_before_aborted_record_requires_manual_review(
    tmp_path: Path,
):
    workspace, journal, details = _crash_at(tmp_path, "cleanup_unrecorded")

    result = _recover(workspace, journal, details["transaction_id"])

    # The stage may have been removed, but the durable journal still says STAGED.
    # Absence alone cannot prove whether it was deleted or moved; do not infer ABORTED.
    assert result.action is RecoveryAction.MANUAL_REVIEW
    assert result.resulting_state is CreateTransactionState.RECOVERY_REQUIRED
    assert not (workspace / details["stage_name"]).exists()
    assert not (workspace / "created.txt").exists()
