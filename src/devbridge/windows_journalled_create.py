"""Journal-aware Windows create-only publication adapter.

This adapter coordinates the existing held-HANDLE staged writer with the durable
create journal and explicit recovery executor. It is not registered as an MCP tool.
"""
from __future__ import annotations

import hashlib
from os import PathLike
from pathlib import Path
import sys

from devbridge.create_journal import (
    CreateFileIdentity,
    CreateJournalError,
    CreateTransactionJournal,
    CreateTransactionState,
)
from devbridge.create_recovery import RecoveryAction
from devbridge.windows_native_api import (
    WindowsFileIdentity,
    WindowsNativeFilesystemError,
)
from devbridge.windows_native_fs_create import (
    WindowsCreateResult,
    WindowsStagedFile,
    _parse_workspace_relative_path,
    _verify_published_name,
)
from devbridge.windows_native_fs_recovery import WindowsCreateRecoveryExecutor
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain


class WindowsJournalledCreateError(RuntimeError):
    """Create failed and its durable journal was safely aborted or quarantined."""


class WindowsJournalledCreateAdapter:
    """Create one new file and persist every durable stage/publication transition."""

    def __init__(
        self,
        recovery: WindowsCreateRecoveryExecutor | None = None,
    ) -> None:
        self._recovery = recovery or WindowsCreateRecoveryExecutor()

    @staticmethod
    def _create_identity(identity: WindowsFileIdentity) -> CreateFileIdentity:
        return CreateFileIdentity(identity.volume_serial, identity.file_id.hex())

    @staticmethod
    def _result_from_record(record) -> WindowsCreateResult:
        identity = record.stage_identity
        if identity is None:
            raise WindowsJournalledCreateError(
                "Published journal record has no durable file identity."
            )
        return WindowsCreateResult(
            identity=WindowsFileIdentity(identity.volume_serial, bytes.fromhex(identity.file_id_hex)),
            size_bytes=record.expected_size_bytes,
            sha256=record.expected_sha256,
        )

    def create(
        self,
        workspace_root: str | PathLike[str],
        transaction_id: str,
        content: bytes,
        *,
        journal: CreateTransactionJournal,
    ) -> WindowsCreateResult:
        """Create exactly the journalled target; never replace an existing name."""
        if sys.platform != "win32":
            raise OSError("Journalled Windows create is available only on Windows.")
        if not isinstance(journal, CreateTransactionJournal):
            raise TypeError("journal must be a CreateTransactionJournal.")
        if not isinstance(content, bytes) or b"\\x00" in content:
            raise ValueError("Create content must be bounded UTF-8 text bytes.")
        try:
            content.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("Create content must be strict UTF-8.") from exc

        record = journal.get(transaction_id)
        if record.state is not CreateTransactionState.PREPARING:
            raise WindowsJournalledCreateError("Only a PREPARING transaction can enter the create adapter.")
        digest = hashlib.sha256(content).hexdigest()
        if digest != record.expected_sha256 or len(content) != record.expected_size_bytes:
            raise WindowsJournalledCreateError(
                "Create bytes do not match the content digest and size durably bound to the transaction."
            )
        parent_parts, leaf_name = _parse_workspace_relative_path(record.relative_path)
        if (
            "/".join(parent_parts) != record.parent_path
            or leaf_name != record.target_name
        ):
            raise WindowsJournalledCreateError("Journal path components are inconsistent.")

        staged: WindowsStagedFile | None = None
        try:
            with WindowsDirectoryChain.open_workspace_root(
                workspace_root,
                deny_delete_share=True,
            ) as parent:
                for component in parent_parts:
                    parent.descend(component)
                if parent.identity_chain != record.parent_identity_chain:
                    raise WindowsNativeFilesystemError(
                        "The held parent HANDLE identity chain changed after approval."
                    )

                staged = WindowsStagedFile.create_relative(parent, record.stage_name)
                initial_identity, initial_size, initial_links = staged.inspect()
                if initial_size != 0 or initial_links != 1:
                    raise WindowsNativeFilesystemError(
                        "New staging object is not an empty, single-link regular file."
                    )
                create_identity = self._create_identity(initial_identity)
                journal.mark_stage_created(
                    transaction_id,
                    stage_identity=create_identity,
                )

                staged.write_all(content)
                staged.flush()
                written_identity, written_size, written_links = staged.inspect()
                if (
                    written_identity != initial_identity
                    or written_size != len(content)
                    or written_links != 1
                ):
                    raise WindowsNativeFilesystemError(
                        "Staged file identity, size, or hard-link count changed during write."
                    )
                read_back = staged._read_exact(len(content))
                if read_back != content:
                    raise WindowsNativeFilesystemError(
                        "Same-HANDLE staged read-back differs from the approved content."
                    )
                observed_digest = hashlib.sha256(read_back).hexdigest()
                journal.mark_ready(
                    transaction_id,
                    stage_identity=create_identity,
                    observed_sha256=observed_digest,
                    observed_size_bytes=len(read_back),
                )

                staged.publish_no_replace(parent, leaf_name)
                published_identity, published_size, published_links = staged.inspect()
                if (
                    published_identity != initial_identity
                    or published_size != len(content)
                    or published_links != 1
                ):
                    raise WindowsNativeFilesystemError(
                        "Published file identity or metadata changed during no-replace publication."
                    )
                _verify_published_name(parent, leaf_name, initial_identity)
                journal.mark_published(
                    transaction_id,
                    published_identity=create_identity,
                )
                result = WindowsCreateResult(
                    identity=initial_identity,
                    size_bytes=len(content),
                    sha256=observed_digest,
                )
                staged.close()
                staged = None
                return result
        except BaseException as primary:
            if staged is not None:
                try:
                    staged.close()
                except OSError as close_error:
                    raise WindowsJournalledCreateError(
                        "Create failed and the stage HANDLE could not be closed; manual recovery is required."
                    ) from primary
                staged = None

            try:
                outcome = self._recovery.recover(
                    journal,
                    transaction_id,
                    workspace_root=workspace_root,
                )
            except (OSError, CreateJournalError, ValueError) as recovery_error:
                raise WindowsJournalledCreateError(
                    "Create failed and durable recovery could not complete; manual review is required."
                ) from primary

            if outcome.action in (RecoveryAction.MARK_PUBLISHED, RecoveryAction.KEEP_PUBLISHED):
                final_record = journal.get(transaction_id)
                if final_record.state is CreateTransactionState.PUBLISHED:
                    return self._result_from_record(final_record)

            raise WindowsJournalledCreateError(
                f"Create failed; recovery outcome is {outcome.action.value} "
                f"with journal state {outcome.resulting_state.value}. "
                "Inspect the recovery journal before retrying."
            ) from primary
        finally:
            if staged is not None:
                staged.close()
