"""Subprocess worker that terminates at explicit create-transaction crash windows.

This is test-only code. os._exit deliberately bypasses Python cleanup so Windows
closes the process HANDLE table as it would after abrupt process termination.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import secrets
import sys

from devbridge.create_journal import CreateFileIdentity, CreateTransactionJournal
from devbridge.windows_native_fs_create import WindowsStagedFile
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain


EXIT_CODE = 73
CONTENT = "crash recovery سلام".encode("utf-8")


def _persist_metadata(path: Path, *, transaction_id: str, stage_name: str) -> None:
    payload = json.dumps(
        {"transaction_id": transaction_id, "stage_name": stage_name},
        separators=(",", ":"),
    )
    with path.open("w", encoding="utf-8") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())


def _crash() -> None:
    sys.stdout.flush()
    sys.stderr.flush()
    os._exit(EXIT_CODE)


def main() -> None:
    if len(sys.argv) != 5:
        raise SystemExit("usage: worker SCENARIO WORKSPACE_ROOT DATABASE METADATA")
    scenario = sys.argv[1]
    root = Path(sys.argv[2])
    database = Path(sys.argv[3])
    metadata = Path(sys.argv[4])
    allowed = {
        "preparing",
        "unknown_stage_identity",
        "staged",
        "ready",
        "published_unrecorded",
        "published",
        "cleanup_unrecorded",
    }
    if scenario not in allowed:
        raise SystemExit("unknown crash scenario")

    digest = hashlib.sha256(CONTENT).hexdigest()
    stage_name = ".__devbridge_stage__" + secrets.token_hex(16)
    journal = CreateTransactionJournal(database)

    with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as parent:
        record = journal.create(
            workspace="project",
            relative_path="created.txt",
            stage_name=stage_name,
            parent_identity_chain=parent.identity_chain,
            expected_sha256=digest,
            expected_size_bytes=len(CONTENT),
        )
        _persist_metadata(
            metadata,
            transaction_id=record.transaction_id,
            stage_name=stage_name,
        )
        if scenario == "preparing":
            _crash()

        staged = WindowsStagedFile.create_relative(parent, stage_name)
        if scenario == "unknown_stage_identity":
            staged.write_all(CONTENT)
            staged.flush()
            staged.close()
            _crash()

        staged.write_all(CONTENT)
        staged.flush()
        native_identity, size, links = staged.inspect()
        if size != len(CONTENT) or links != 1:
            raise RuntimeError("staged file metadata did not match the test fixture")
        identity = CreateFileIdentity(
            native_identity.volume_serial,
            native_identity.file_id.hex(),
        )
        record = journal.mark_stage_created(
            record.transaction_id,
            stage_identity=identity,
        )
        if scenario == "staged":
            staged.close()
            _crash()
        if scenario == "cleanup_unrecorded":
            staged.mark_delete()
            staged.close()
            _crash()

        read_back = staged._read_exact(len(CONTENT))
        if read_back != CONTENT:
            raise RuntimeError("same-HANDLE read-back differed from test content")
        record = journal.mark_ready(
            record.transaction_id,
            stage_identity=identity,
            observed_sha256=hashlib.sha256(read_back).hexdigest(),
            observed_size_bytes=len(read_back),
        )
        if scenario == "ready":
            staged.close()
            _crash()

        staged.publish_no_replace(parent, "created.txt")
        staged.close()
        if scenario == "published_unrecorded":
            _crash()

        journal.mark_published(
            record.transaction_id,
            published_identity=identity,
        )
        if scenario == "published":
            _crash()

    raise RuntimeError("worker scenario did not terminate at its requested crash point")


if __name__ == "__main__":
    main()
