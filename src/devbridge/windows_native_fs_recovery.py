"""Windows-native recovery for journalled create-only file operations.

This executor is deliberately explicit: it runs only when a caller invokes it
with a trusted workspace-root mapping. All file lookups are relative to held
parent directory HANDLEs. Cleanup uses a verified file HANDLE, never a path.
It never replays writes, completes renames, consumes approvals, or creates files.
"""
from __future__ import annotations

import ctypes
import hashlib
import sys
from dataclasses import dataclass
from os import PathLike

from devbridge.create_journal import (
    CreateFileIdentity,
    CreateJournalError,
    CreateTransactionJournal,
    CreateTransactionState,
    RecoveryReason,
)
from devbridge.create_recovery import (
    FileObservation,
    ObservationCompleteness,
    RecoveryAction,
    RecoveryDecision,
    classify_create_recovery,
)
from devbridge.windows_native_api import (
    FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_INFO_CLASS_ATTRIBUTE_TAG,
    FILE_INFO_CLASS_STANDARD,
    FILE_OPEN,
    FILE_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE,
    FILE_SHARE_READ,
    FILE_SHARE_WRITE,
    FILE_SYNCHRONOUS_IO_NONALERT,
    SYNCHRONIZE,
    STATUS_END_OF_FILE,
    FileAttributeTagInfo,
    FileStandardInfo,
    IoStatusBlock,
    ObjectAttributes,
    UnicodeString,
    WindowsNativeFilesystemError,
    file_identity,
    query_handle_info,
    validate_component,
    windows_api,
)
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain

FILE_READ_DATA = 0x0001
DELETE = 0x00010000
FILE_NON_DIRECTORY_FILE = 0x00000040
FILE_INFO_CLASS_DISPOSITION = 4
MAX_RECOVERY_READ_BYTES = 8 * 1024
STATUS_OBJECT_NAME_NOT_FOUND = ctypes.c_long(0xC0000034).value
STATUS_OBJECT_PATH_NOT_FOUND = ctypes.c_long(0xC000003A).value


@dataclass(frozen=True, slots=True)
class WindowsRecoveryOutcome:
    transaction_id: str
    action: RecoveryAction
    resulting_state: CreateTransactionState
    reason: str


class _OpenedRecoveryFile:
    """Owns a no-follow leaf HANDLE opened relative to a held directory HANDLE."""

    __slots__ = ("_handle", "_closed", "_delete_access")

    def __init__(self, handle: int, *, delete_access: bool) -> None:
        self._handle = int(handle)
        self._closed = False
        self._delete_access = delete_access

    @classmethod
    def open_relative(
        cls,
        parent: WindowsDirectoryChain,
        name_component: str,
        *,
        delete_access: bool = False,
        read_content: bool = False,
    ) -> "_OpenedRecoveryFile | None":
        """Open an existing leaf relative to the exact held parent HANDLE.

        None means only the two authoritative NTSTATUS name/path-not-found
        responses. Access denial, sharing conflicts, I/O errors and all other
        failures raise and must never be interpreted as absence.
        """
        if sys.platform != "win32":
            raise OSError("Windows recovery is available only on Windows.")
        parent._ensure_open()
        validate_component(name_component)

        name_buffer = ctypes.create_unicode_buffer(name_component)
        encoded_name = name_component.encode("utf-16-le", errors="strict")
        name = UnicodeString(
            len(encoded_name),
            len(encoded_name) + 2,
            ctypes.cast(name_buffer, ctypes.c_void_p).value,
        )
        attributes = ObjectAttributes(
            ctypes.sizeof(ObjectAttributes),
            parent._handles[-1]._handle,
            ctypes.pointer(name),
            0x00000040,  # OBJ_CASE_INSENSITIVE
            None,
            None,
        )

        desired_access = FILE_READ_ATTRIBUTES | SYNCHRONIZE
        if read_content:
            desired_access |= FILE_READ_DATA
        if delete_access:
            desired_access |= DELETE

        # A recovery delete handle excludes new writers and delete-capable opens.
        # Observation handles permit ordinary concurrent access but never follow reparse points.
        share_access = FILE_SHARE_READ if (delete_access or read_content) else (
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        )
        options = FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT
        if delete_access:
            options |= FILE_NON_DIRECTORY_FILE

        _, ntdll = windows_api()
        status_block = IoStatusBlock()
        handle = ctypes.c_void_p()
        status = ntdll.NtCreateFile(
            ctypes.byref(handle),
            desired_access,
            ctypes.byref(attributes),
            ctypes.byref(status_block),
            None,
            0,
            share_access,
            FILE_OPEN,
            options,
            None,
            0,
        )

        if status in (STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND):
            return None
        if status < 0:
            raise WindowsNativeFilesystemError(
                f"Handle-relative recovery open failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
            )
        if not handle.value:
            raise WindowsNativeFilesystemError("NtCreateFile returned an empty recovery HANDLE.")
        return cls(int(handle.value), delete_access=delete_access)

    def _ensure_open(self) -> None:
        if self._closed:
            raise WindowsNativeFilesystemError("Recovery file HANDLE is already closed.")

    def _metadata(self) -> tuple[CreateFileIdentity, int, int, bool, bool, bool]:
        self._ensure_open()
        attrs = query_handle_info(
            self._handle, FILE_INFO_CLASS_ATTRIBUTE_TAG, FileAttributeTagInfo
        )
        standard = query_handle_info(
            self._handle, FILE_INFO_CLASS_STANDARD, FileStandardInfo
        )
        native_identity = file_identity(self._handle)
        identity = CreateFileIdentity(
            native_identity.volume_serial,
            native_identity.file_id.hex(),
        )
        size = int(standard.EndOfFile)
        if size < 0:
            raise WindowsNativeFilesystemError("A negative file size was returned by the filesystem.")
        return (
            identity,
            size,
            int(standard.NumberOfLinks),
            bool(attrs.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT),
            bool(standard.Directory),
            bool(standard.DeletePending),
        )

    def _read_digest(self, expected_size: int) -> str:
        """Hash bounded bytes read from this same HANDLE using explicit offsets."""
        self._ensure_open()
        if expected_size < 0 or expected_size > MAX_RECOVERY_READ_BYTES:
            raise WindowsNativeFilesystemError(
                "READY target exceeds the bounded recovery verification size."
            )
        _, ntdll = windows_api()
        digest = hashlib.sha256()
        offset = 0
        while offset < expected_size:
            requested = min(64 * 1024, expected_size - offset)
            buffer = ctypes.create_string_buffer(requested)
            status_block = IoStatusBlock()
            byte_offset = ctypes.c_longlong(offset)
            status = ntdll.NtReadFile(
                ctypes.c_void_p(self._handle),
                None,
                None,
                None,
                ctypes.byref(status_block),
                buffer,
                requested,
                ctypes.byref(byte_offset),
                None,
            )
            if status == STATUS_END_OF_FILE:
                break
            if status < 0:
                raise WindowsNativeFilesystemError(
                    f"READY target read failed with NTSTATUS 0x{status & 0xFFFFFFFF:08X}."
                )
            transferred = int(status_block.Information)
            if transferred <= 0 or transferred > requested:
                raise WindowsNativeFilesystemError(
                    "READY target read returned an invalid byte count."
                )
            digest.update(ctypes.string_at(buffer, transferred))
            offset += transferred
        if offset != expected_size:
            raise WindowsNativeFilesystemError(
                "READY target was shorter than the journalled byte count."
            )
        return digest.hexdigest()

    def observe(self, *, verify_content: bool = False) -> FileObservation:
        """Build a handle-derived observation and optionally verify READY content."""
        before = self._metadata()
        identity, size, links, reparse, directory, delete_pending = before
        sha256 = None

        if verify_content and not (reparse or directory or delete_pending) and links == 1:
            sha256 = self._read_digest(size)

        after = self._metadata()
        if after != before:
            raise WindowsNativeFilesystemError(
                "Recovery file metadata changed during observation; discard this observation."
            )
        return FileObservation(
            identity=identity,
            link_count=links,
            is_reparse_point=reparse,
            is_directory=directory,
            content_sha256=sha256,
            content_size_bytes=size if sha256 is not None else None,
            delete_pending=delete_pending,
        )

    def mark_delete(self) -> None:
        """Mark only the object represented by this exact DELETE-capable HANDLE."""
        self._ensure_open()
        if not self._delete_access:
            raise WindowsNativeFilesystemError("The recovery HANDLE lacks DELETE access.")
        kernel32, _ = windows_api()
        disposition = ctypes.c_ubyte(1)
        if not kernel32.SetFileInformationByHandle(
            ctypes.c_void_p(self._handle),
            FILE_INFO_CLASS_DISPOSITION,
            ctypes.byref(disposition),
            ctypes.sizeof(disposition),
        ):
            raise ctypes.WinError(ctypes.get_last_error())

    def close(self) -> None:
        if self._closed:
            return
        kernel32, _ = windows_api()
        handle, self._handle = self._handle, 0
        self._closed = True
        if not kernel32.CloseHandle(ctypes.c_void_p(handle)):
            raise ctypes.WinError(ctypes.get_last_error())

    def __enter__(self) -> "_OpenedRecoveryFile":
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


class WindowsCreateRecoveryExecutor:
    """Explicit recovery executor for journalled create-only transactions.

    The caller must pass a workspace root resolved from the trusted workspace
    registry. This method is not called automatically at server start and is not
    exposed as an MCP tool.
    """

    def recover(
        self,
        journal: CreateTransactionJournal,
        transaction_id: str,
        *,
        workspace_root: str | PathLike[str],
    ) -> WindowsRecoveryOutcome:
        if sys.platform != "win32":
            raise OSError("Windows create recovery is available only on Windows.")

        record = journal.get(transaction_id)
        if record.state is CreateTransactionState.ABORTED:
            return WindowsRecoveryOutcome(
                transaction_id, RecoveryAction.NO_ACTION, record.state,
                "The transaction is already aborted.",
            )
        if record.state is CreateTransactionState.RECOVERY_REQUIRED:
            return WindowsRecoveryOutcome(
                transaction_id, RecoveryAction.MANUAL_REVIEW, record.state,
                "The transaction is already quarantined for manual review.",
            )

        try:
            with WindowsDirectoryChain.open_workspace_root(
                workspace_root,
                deny_delete_share=True,
            ) as parent:
                if record.parent_path:
                    for component in record.parent_path.split("/"):
                        validate_component(component)
                        parent.descend(component)

                if parent.identity_chain != record.parent_identity_chain:
                    return self._quarantine(
                        journal,
                        record.transaction_id,
                        record.state,
                        RecoveryReason.PARENT_IDENTITY_CHANGED,
                        "The held parent HANDLE identity chain differs from the journal.",
                    )

                stage, target = self._observe_both(parent, record)
                decision = classify_create_recovery(
                    record,
                    observed_parent_identity_chain=parent.identity_chain,
                    stage=stage,
                    target=target,
                    observation_completeness=ObservationCompleteness.COMPLETE,
                )

                if decision.action is RecoveryAction.MARK_PUBLISHED:
                    if target is None:
                        return self._quarantine(
                            journal, transaction_id, record.state,
                            RecoveryReason.JOURNAL_INCONSISTENT,
                            "Recovery planner requested publication without a target HANDLE observation.",
                        )
                    updated = journal.mark_published(
                        transaction_id,
                        published_identity=target.identity,
                    )
                    return WindowsRecoveryOutcome(
                        transaction_id, decision.action, updated.state, decision.reason
                    )

                if decision.action is RecoveryAction.REMOVE_EXACT_STAGE:
                    return self._remove_exact_stage(
                        journal, record, parent
                    )

                if decision.action is RecoveryAction.MANUAL_REVIEW:
                    recovery_reason = self._reason_for_decision(record, decision)
                    return self._quarantine(
                        journal,
                        transaction_id,
                        record.state,
                        recovery_reason,
                        decision.reason,
                    )

                return WindowsRecoveryOutcome(
                    transaction_id, decision.action, record.state, decision.reason
                )
        except (OSError, ValueError, CreateJournalError) as exc:
            # A failed/open-incomplete lookup is not proof that a name is absent.
            return self._quarantine(
                journal,
                transaction_id,
                record.state,
                RecoveryReason.OPERATOR_INTERVENTION,
                f"Recovery could not complete its handle-relative inspection: {type(exc).__name__}.",
            )

    def _observe_both(
        self,
        parent: WindowsDirectoryChain,
        record,
    ) -> tuple[FileObservation | None, FileObservation | None]:
        verify_ready = record.state is CreateTransactionState.READY
        stage_handle = _OpenedRecoveryFile.open_relative(
            parent,
            record.stage_name,
            read_content=verify_ready,
        )
        try:
            if stage_handle is None:
                stage = None
            else:
                stage_observation = stage_handle.observe()
                if verify_ready and stage_observation.identity == record.stage_identity:
                    stage_observation = stage_handle.observe(verify_content=True)
                    if stage_observation.content_sha256 is None:
                        raise WindowsNativeFilesystemError(
                            "The READY stage content could not be verified through its HANDLE."
                        )
                stage = stage_observation
        finally:
            if stage_handle is not None:
                stage_handle.close()

        target_handle = _OpenedRecoveryFile.open_relative(
            parent,
            record.target_name,
            read_content=verify_ready,
        )
        try:
            if target_handle is None:
                target = None
            else:
                target_observation = target_handle.observe()
                # Read/hash only the exact READY object. An unrelated existing target
                # may legitimately be larger than the create-preview size limit.
                if verify_ready and target_observation.identity == record.stage_identity:
                    target_observation = target_handle.observe(verify_content=True)
                    if target_observation.content_sha256 is None:
                        raise WindowsNativeFilesystemError(
                            "The READY target content could not be verified through its HANDLE."
                        )
                target = target_observation
        finally:
            if target_handle is not None:
                target_handle.close()
        return stage, target

    def _remove_exact_stage(
        self,
        journal: CreateTransactionJournal,
        record,
        parent: WindowsDirectoryChain,
    ) -> WindowsRecoveryOutcome:
        expected = record.stage_identity
        if expected is None:
            return self._quarantine(
                journal, record.transaction_id, record.state,
                RecoveryReason.UNKNOWN_STAGE_IDENTITY,
                "The journal does not contain an exact staging-file identity.",
            )

        stage_handle = _OpenedRecoveryFile.open_relative(
            parent,
            record.stage_name,
            delete_access=True,
            read_content=record.state is CreateTransactionState.READY,
        )
        if stage_handle is None:
            return self._quarantine(
                journal, record.transaction_id, record.state,
                RecoveryReason.EXPECTED_OBJECT_MISSING,
                "The staging name disappeared before exact-handle cleanup.",
            )

        stage_identity: CreateFileIdentity | None = None
        try:
            stage_observation = stage_handle.observe(
                verify_content=record.state is CreateTransactionState.READY
            )
            stage_identity = stage_observation.identity
            if (
                stage_identity != expected
                or stage_observation.is_reparse_point
                or stage_observation.is_directory
                or stage_observation.delete_pending
                or stage_observation.link_count != 1
                or (
                    record.state is CreateTransactionState.READY
                    and (
                        stage_observation.content_sha256 != record.expected_sha256
                        or stage_observation.content_size_bytes != record.expected_size_bytes
                    )
                )
            ):
                return self._quarantine(
                    journal, record.transaction_id, record.state,
                    RecoveryReason.STAGE_IDENTITY_MISMATCH,
                    "The staging HANDLE does not identify the exact safe single-link file with approved content recorded in the journal.",
                )

            # Re-open the target while the DELETE-capable stage HANDLE is held.
            # If it is a hard-link alias of the stage object, the identity comparison
            # prevents deletion; any sharing or lookup error fails closed upstream.
            target_handle = _OpenedRecoveryFile.open_relative(
                parent,
                record.target_name,
            )
            try:
                target_observation = (
                    target_handle.observe() if target_handle is not None else None
                )
            finally:
                if target_handle is not None:
                    target_handle.close()

            if target_observation is not None and target_observation.identity == expected:
                return self._quarantine(
                    journal, record.transaction_id, record.state,
                    RecoveryReason.TARGET_IDENTITY_MISMATCH,
                    "The target name identifies the staged file; cleanup is prohibited.",
                )

            stage_handle.mark_delete()
        finally:
            stage_handle.close()

        # After exact-HANDLE disposition and close, prove the staging name is absent.
        remaining_stage = _OpenedRecoveryFile.open_relative(parent, record.stage_name)
        try:
            if remaining_stage is not None:
                remaining_observation = remaining_stage.observe()
                return self._quarantine(
                    journal, record.transaction_id, record.state,
                    RecoveryReason.STAGE_IDENTITY_MISMATCH,
                    "A staging name remains or was replaced after exact-HANDLE cleanup.",
                )
        finally:
            if remaining_stage is not None:
                remaining_stage.close()

        # Re-observe the target after cleanup. The journal must not mark ABORTED
        # if the target now identifies the supposedly removed stage object.
        final_target = _OpenedRecoveryFile.open_relative(parent, record.target_name)
        try:
            if final_target is None:
                target_identity = None
                target_absence_confirmed = True
            else:
                final_target_observation = final_target.observe()
                target_identity = final_target_observation.identity
                target_absence_confirmed = False
                if target_identity == expected:
                    return self._quarantine(
                        journal, record.transaction_id, record.state,
                        RecoveryReason.TARGET_IDENTITY_MISMATCH,
                        "The target name identifies the staged file after cleanup; manual review is required.",
                    )
        finally:
            if final_target is not None:
                final_target.close()

        updated = journal.mark_aborted_after_cleanup(
            record.transaction_id,
            cleanup_identity=expected,
            target_identity=target_identity,
            target_absence_confirmed=target_absence_confirmed,
        )
        return WindowsRecoveryOutcome(
            record.transaction_id,
            RecoveryAction.REMOVE_EXACT_STAGE,
            updated.state,
            "The exact staged file HANDLE was deleted; no path-based delete was used.",
        )

    @staticmethod
    def _reason_for_decision(record, decision: RecoveryDecision) -> RecoveryReason:
        reason = decision.reason.lower()
        if "parent" in reason:
            return RecoveryReason.PARENT_IDENTITY_CHANGED
        if "stage" in reason and ("identity" in reason or "different file" in reason):
            return RecoveryReason.STAGE_IDENTITY_MISMATCH
        if "target" in reason:
            return RecoveryReason.TARGET_IDENTITY_MISMATCH
        if "reparse" in reason or "hard-link" in reason or "directory" in reason or "delete-pending" in reason:
            return RecoveryReason.UNSAFE_OBJECT_METADATA
        if "missing" in reason:
            return RecoveryReason.EXPECTED_OBJECT_MISSING
        if record.state is CreateTransactionState.PREPARING:
            return RecoveryReason.UNKNOWN_STAGE_IDENTITY
        return RecoveryReason.JOURNAL_INCONSISTENT

    @staticmethod
    def _quarantine(
        journal: CreateTransactionJournal,
        transaction_id: str,
        state: CreateTransactionState,
        reason: RecoveryReason,
        explanation: str,
    ) -> WindowsRecoveryOutcome:
        if state is not CreateTransactionState.RECOVERY_REQUIRED:
            updated = journal.mark_recovery_required(
                transaction_id,
                reason=reason,
            )
            state = updated.state
        return WindowsRecoveryOutcome(
            transaction_id,
            RecoveryAction.MANUAL_REVIEW,
            state,
            explanation,
        )
