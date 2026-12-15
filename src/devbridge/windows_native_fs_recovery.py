"""Explicit Windows executor for journalled create-only recovery."""
from __future__ import annotations

import sys
from dataclasses import dataclass
from os import PathLike

from devbridge.create_journal import (
    CreateFileIdentity, CreateJournalConflict, CreateJournalError,
    CreateTransactionJournal, CreateTransactionState, RecoveryReason,
)
from devbridge.create_recovery import (
    FileObservation, ObservationCompleteness, RecoveryAction,
    RecoveryDecision, classify_create_recovery,
)
from devbridge.windows_native_api import WindowsFileIdentity
from devbridge.windows_native_fs_create import WindowsRecoveryFile
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain


def _as_journal_identity(value: WindowsFileIdentity) -> CreateFileIdentity:
    return CreateFileIdentity(value.volume_serial, value.file_id.hex())


def _as_windows_identity(value: CreateFileIdentity) -> WindowsFileIdentity:
    return WindowsFileIdentity(value.volume_serial, bytes.fromhex(value.file_id_hex))


@dataclass(frozen=True, slots=True)
class WindowsRecoveryOutcome:
    transaction_id: str
    action: RecoveryAction
    resulting_state: CreateTransactionState
    reason: str


class WindowsCreateRecoveryExecutor:
    """Recover one explicit transaction; never runs at startup or through MCP."""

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
            return self._outcome(record, RecoveryAction.NO_ACTION, "Already aborted.")
        if record.state is CreateTransactionState.RECOVERY_REQUIRED:
            return self._outcome(record, RecoveryAction.MANUAL_REVIEW, "Already quarantined.")

        try:
            with WindowsDirectoryChain.open_workspace_root(
                workspace_root, deny_delete_share=True
            ) as parent:
                for component in filter(None, record.parent_path.split("/")):
                    parent.descend(component)
                if parent.identity_chain != record.parent_identity_chain:
                    return self._quarantine(
                        journal, record, RecoveryReason.PARENT_IDENTITY_CHANGED,
                        "Held parent HANDLE identities differ from the journal.",
                    )

                stage = self._observe_leaf(parent, record.stage_name, record, verify_ready=True)
                target = self._observe_leaf(parent, record.target_name, record, verify_ready=True)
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
                            journal, record, RecoveryReason.JOURNAL_INCONSISTENT,
                            "Planner requested publication without a target observation.",
                        )
                    updated = journal.mark_published(
                        transaction_id, published_identity=target.identity
                    )
                    return self._outcome(updated, decision.action, decision.reason)

                if decision.action is RecoveryAction.REMOVE_EXACT_STAGE:
                    return self._remove_exact_stage(journal, record, parent)

                if decision.action is RecoveryAction.MANUAL_REVIEW:
                    return self._quarantine(
                        journal, record, self._reason_for(record, decision), decision.reason
                    )
                return self._outcome(record, decision.action, decision.reason)
        except (OSError, ValueError, CreateJournalError, CreateJournalConflict) as exc:
            return self._quarantine(
                journal, record, RecoveryReason.OPERATOR_INTERVENTION,
                f"Handle-relative recovery inspection failed: {type(exc).__name__}.",
            )

    def _observe_leaf(
        self, parent: WindowsDirectoryChain, name: str, record, *, verify_ready: bool
    ) -> FileObservation | None:
        opened = WindowsRecoveryFile.open_relative(parent, name)
        if opened is None:
            return None
        try:
            native_id, size, links = opened.inspect()
            identity = _as_journal_identity(native_id)
            digest = None
            content_size = None
            if verify_ready and record.state is CreateTransactionState.READY and identity == record.stage_identity:
                native_id, size, digest = opened.read_digest()
                content_size = size
            return FileObservation(
                identity=_as_journal_identity(native_id),
                link_count=links,
                content_sha256=digest,
                content_size_bytes=content_size,
            )
        finally:
            opened.close()

    def _remove_exact_stage(
        self, journal: CreateTransactionJournal, record, parent: WindowsDirectoryChain
    ) -> WindowsRecoveryOutcome:
        expected = record.stage_identity
        if expected is None:
            return self._quarantine(
                journal, record, RecoveryReason.UNKNOWN_STAGE_IDENTITY,
                "Journal has no recorded stage file identity.",
            )

        stage = WindowsRecoveryFile.open_relative(
            parent, record.stage_name, delete_access=True
        )
        if stage is None:
            return self._quarantine(
                journal, record, RecoveryReason.EXPECTED_OBJECT_MISSING,
                "Stage name disappeared before exact-handle cleanup.",
            )

        try:
            native_id, size, links = stage.inspect()
            if _as_journal_identity(native_id) != expected or links != 1:
                return self._quarantine(
                    journal, record, RecoveryReason.STAGE_IDENTITY_MISMATCH,
                    "DELETE-capable stage HANDLE does not match the exact single-link journal identity.",
                )
            if record.state is CreateTransactionState.READY:
                digest_id, digest_size, digest = stage.read_digest()
                if (
                    _as_journal_identity(digest_id) != expected
                    or digest_size != record.expected_size_bytes
                    or digest != record.expected_sha256
                ):
                    return self._quarantine(
                        journal, record, RecoveryReason.STAGE_IDENTITY_MISMATCH,
                        "READY stage content differs from the approved digest or size.",
                    )

            # Restrictive sharing on the held stage HANDLE makes a hard-link alias
            # lookup fail closed; a distinct target can be observed normally.
            target = WindowsRecoveryFile.open_relative(parent, record.target_name)
            try:
                target_identity = None
                target_absent = target is None
                if target is not None:
                    target_native, _, _ = target.inspect()
                    target_identity = _as_journal_identity(target_native)
                    target_absent = False
                    if target_identity == expected:
                        return self._quarantine(
                            journal, record, RecoveryReason.TARGET_IDENTITY_MISMATCH,
                            "Target name identifies the staged object; cleanup refused.",
                        )
            finally:
                if target is not None:
                    target.close()

            stage.mark_delete(native_id)
        finally:
            stage.close()

        remaining = WindowsRecoveryFile.open_relative(parent, record.stage_name)
        try:
            if remaining is not None:
                return self._quarantine(
                    journal, record, RecoveryReason.STAGE_IDENTITY_MISMATCH,
                    "Stage name remains or was replaced after exact-handle cleanup.",
                )
        finally:
            if remaining is not None:
                remaining.close()

        final_target = WindowsRecoveryFile.open_relative(parent, record.target_name)
        try:
            if final_target is None:
                target_identity = None
                target_absent = True
            else:
                target_native, _, _ = final_target.inspect()
                target_identity = _as_journal_identity(target_native)
                target_absent = False
                if target_identity == expected:
                    return self._quarantine(
                        journal, record, RecoveryReason.TARGET_IDENTITY_MISMATCH,
                        "Target identifies the staged object after cleanup.",
                    )
        finally:
            if final_target is not None:
                final_target.close()

        updated = journal.mark_aborted_after_cleanup(
            record.transaction_id,
            cleanup_identity=expected,
            target_identity=target_identity,
            target_absence_confirmed=target_absent,
        )
        return self._outcome(
            updated, RecoveryAction.REMOVE_EXACT_STAGE,
            "Exact stage HANDLE deleted; no path-based delete was used.",
        )

    @staticmethod
    def _reason_for(record, decision: RecoveryDecision) -> RecoveryReason:
        message = decision.reason.lower()
        if "parent" in message:
            return RecoveryReason.PARENT_IDENTITY_CHANGED
        if "target" in message:
            return RecoveryReason.TARGET_IDENTITY_MISMATCH
        if "stage" in message or "hard-link" in message or "reparse" in message:
            return RecoveryReason.STAGE_IDENTITY_MISMATCH
        if "missing" in message:
            return RecoveryReason.EXPECTED_OBJECT_MISSING
        if record.state is CreateTransactionState.PREPARING:
            return RecoveryReason.UNKNOWN_STAGE_IDENTITY
        return RecoveryReason.JOURNAL_INCONSISTENT

    @staticmethod
    def _quarantine(journal, record, reason, explanation):
        if record.state is not CreateTransactionState.RECOVERY_REQUIRED:
            record = journal.mark_recovery_required(record.transaction_id, reason=reason)
        return WindowsCreateRecoveryExecutor._outcome(
            record, RecoveryAction.MANUAL_REVIEW, explanation
        )

    @staticmethod
    def _outcome(record, action, reason):
        return WindowsRecoveryOutcome(
            record.transaction_id, action, record.state, reason
        )
