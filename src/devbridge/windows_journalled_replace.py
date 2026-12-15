"""Journalled, handle-relative Windows text-file replacement adapter.

This adapter is invoked only after the normal file.replace approval is consumed.
It uses a durable backup-preserve intent before moving the original, and never
replaces an existing target name. Backups are retained after successful publish.
"""
from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass
from pathlib import Path

from devbridge.create_journal import CreateFileIdentity
from devbridge.replace_journal import (
    MAX_REPLACE_BYTES,
    ReplaceState,
    ReplaceTransactionJournal,
)
from devbridge.windows_native_api import WindowsNativeFilesystemError
from devbridge.windows_native_fs_create import MAX_CREATE_BYTES, WindowsStagedFile
from devbridge.windows_native_fs_replace_spike import WindowsReplaceTarget
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain


@dataclass(frozen=True, slots=True)
class WindowsReplaceResult:
    identity: CreateFileIdentity
    backup_identity: CreateFileIdentity
    size_bytes: int
    sha256: str


class WindowsJournalledReplaceAdapter:
    """Perform one approved replacement through held parent/file HANDLEs."""

    def replace(
        self,
        workspace_root: str | Path,
        transaction_id: str,
        content: bytes,
        *,
        journal: ReplaceTransactionJournal,
    ) -> WindowsReplaceResult:
        if sys.platform != "win32":
            raise OSError("Journalled file replacement is available only on Windows.")
        if not isinstance(journal, ReplaceTransactionJournal):
            raise TypeError("journal must be a ReplaceTransactionJournal.")
        if not isinstance(content, bytes) or len(content) > MAX_CREATE_BYTES:
            raise ValueError("Replacement content must be bytes within the 8 KiB approved limit.")
        new_digest = hashlib.sha256(content).hexdigest()
        record = journal.get(transaction_id)
        if record.state is not ReplaceState.PREPARING:
            raise WindowsNativeFilesystemError("Replacement transaction is not in PREPARING state.")
        if (new_digest, len(content)) != (
            record.expected_new_sha256,
            record.expected_new_size_bytes,
        ):
            raise WindowsNativeFilesystemError("Replacement bytes differ from the approved journal binding.")
        if record.expected_old_size_bytes > MAX_REPLACE_BYTES:
            raise WindowsNativeFilesystemError("Original file exceeds the 1 MiB replacement limit.")

        parent = WindowsDirectoryChain.open_workspace_root(
            workspace_root,
            deny_delete_share=True,
        )
        try:
            for component in filter(None, record.parent_path.split("/")):
                parent.descend(component)
            if parent.identity_chain != record.parent_identity_chain:
                raise WindowsNativeFilesystemError(
                    "Workspace parent HANDLE identity chain differs from the approved transaction."
                )

            with WindowsReplaceTarget.open_relative(parent, record.target_name) as original:
                original_identity_native, old_size, old_links = original.inspect()
                original_identity = CreateFileIdentity(
                    original_identity_native.volume_serial,
                    original_identity_native.file_id.hex(),
                )
                old_bytes = original.read_bytes()
                old_digest = hashlib.sha256(old_bytes).hexdigest()
                if (
                    original_identity != record.original_identity
                    or old_links != 1
                    or old_size != record.expected_old_size_bytes
                    or old_digest != record.expected_old_sha256
                ):
                    raise WindowsNativeFilesystemError(
                        "Original target HANDLE identity or content differs from the approved preview."
                    )

                with WindowsStagedFile.create_relative(parent, record.stage_name) as staged:
                    stage_journalled = False
                    try:
                        staged.write_all(content)
                        staged.flush()
                        stage_identity_native, stage_size, stage_links = staged.inspect()
                        stage_identity = CreateFileIdentity(
                            stage_identity_native.volume_serial,
                            stage_identity_native.file_id.hex(),
                        )
                        readback = staged._read_exact(stage_size)
                        if (
                            stage_links != 1
                            or stage_size != len(content)
                            or readback != content
                            or hashlib.sha256(readback).hexdigest() != new_digest
                        ):
                            raise WindowsNativeFilesystemError(
                                "Staged replacement did not pass same-HANDLE read-back verification."
                            )
                        record = journal.mark_stage_created(
                            transaction_id,
                            stage_identity=stage_identity,
                        )
                        stage_journalled = True
                    except BaseException:
                        if not stage_journalled:
                            try:
                                staged.mark_delete()
                            except OSError:
                                pass
                        raise

                    record = journal.mark_ready(
                        transaction_id,
                        stage_identity=stage_identity,
                        observed_sha256=new_digest,
                        observed_size_bytes=len(content),
                    )

                    # Durable intent precedes the first namespace mutation. If the
                    # process stops on either side of the rename, recovery can tell.
                    record = journal.mark_backup_preserve_pending(
                        transaction_id,
                        stage_identity=stage_identity,
                    )
                    original.rename_no_replace(parent, record.backup_name)

                    backup_identity_native, backup_size, backup_links = original.inspect()
                    backup_bytes = original.read_bytes()
                    if (
                        backup_identity_native != original_identity_native
                        or backup_size != old_size
                        or backup_links != 1
                        or backup_bytes != old_bytes
                    ):
                        raise WindowsNativeFilesystemError(
                            "Original backup HANDLE changed after handle-relative rename."
                        )
                    record = journal.mark_backup_preserved(
                        transaction_id,
                        backup_identity=record.original_identity,
                        observed_old_sha256=old_digest,
                        observed_old_size_bytes=old_size,
                        target_absence_confirmed=True,
                    )

                    # Publish only if the original target name is still absent.
                    staged.publish_no_replace(parent, record.target_name)
                    staged.close()

                    # Keep the verified target HANDLE open through the journal transition.
                    # Its restrictive sharing prevents a replacement race before PUBLISHED is durable.
                    with WindowsReplaceTarget.open_relative(parent, record.target_name) as published:
                        published_identity_native, published_size, published_links = published.inspect()
                        published_bytes = published.read_bytes()
                        published_identity = CreateFileIdentity(
                            published_identity_native.volume_serial,
                            published_identity_native.file_id.hex(),
                        )
                        if (
                            published_identity != stage_identity
                            or published_size != len(content)
                            or published_links != 1
                            or published_bytes != content
                            or hashlib.sha256(published_bytes).hexdigest() != new_digest
                        ):
                            raise WindowsNativeFilesystemError(
                                "Published target did not match the exact staged HANDLE and approved bytes."
                            )

                        backup_identity_native, backup_size, backup_links = original.inspect()
                        backup_bytes = original.read_bytes()
                        backup_identity = CreateFileIdentity(
                            backup_identity_native.volume_serial,
                            backup_identity_native.file_id.hex(),
                        )
                        if (
                            backup_identity != record.original_identity
                            or backup_size != old_size
                            or backup_links != 1
                            or backup_bytes != old_bytes
                        ):
                            raise WindowsNativeFilesystemError(
                                "Preserved original backup failed final identity/content verification."
                            )

                        final_record = journal.mark_published(
                            transaction_id,
                            published_identity=published_identity,
                            observed_sha256=new_digest,
                            observed_size_bytes=len(content),
                        )

                        if (
                            final_record.state is not ReplaceState.PUBLISHED
                            or final_record.stage_identity != published_identity
                            or final_record.backup_identity != backup_identity
                        ):
                            raise WindowsNativeFilesystemError(
                                "Published journal state does not match the verified target and backup identities."
                            )

                        return WindowsReplaceResult(
                            identity=published_identity,
                            backup_identity=backup_identity,
                            size_bytes=published_size,
                            sha256=new_digest,
                        )
        finally:
            parent.close()
