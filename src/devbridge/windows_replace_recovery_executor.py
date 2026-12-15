"""Explicit, approval-bound executor for replace recovery decisions.

This executor is not registered as an MCP tool and never runs at startup. Its caller
must first consume a separate file.recover approval bound to the exact transaction,
action, parent chain, identities, content digests and fresh HANDLE observations.
"""
from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass

from devbridge.approvals import ApprovalRecord, ApprovalState, canonicalize_arguments
from devbridge.create_journal import CreateFileIdentity
from devbridge.replace_journal import (
    ReplaceJournalConflict,
    ReplaceReason,
    ReplaceState,
    ReplaceTransaction,
    ReplaceTransactionJournal,
)
from devbridge.replace_recovery import (
    ObservationCompleteness,
    RecoveryAction,
    RecoveryDecision,
    classify_replace_recovery,
)
from devbridge.windows_native_api import WindowsNativeFilesystemError
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain
from devbridge.windows_replace_recovery_observer import (
    WindowsReplaceRecoverySnapshot,
    observe_replace_namespace,
)


class WindowsReplaceRecoveryExecutionError(RuntimeError):
    """An approved recovery action could not be completed or verified."""


@dataclass(frozen=True, slots=True)
class WindowsReplaceRecoveryOutcome:
    transaction_id: str
    action: RecoveryAction
    resulting_state: ReplaceState
    reason: str


def _identity_token(identity: CreateFileIdentity | None) -> str | None:
    if identity is None:
        return None
    return f"{identity.volume_serial:016x}:{identity.file_id_hex}"


def _observation_binding(observation) -> dict[str, object] | None:
    if observation is None:
        return None
    return {
        "identity": _identity_token(observation.identity),
        "link_count": observation.link_count,
        "reparse_point": observation.reparse_point,
        "directory": observation.directory,
        "delete_pending": observation.delete_pending,
        "content_sha256": observation.content_sha256,
        "content_size_bytes": observation.content_size_bytes,
    }


def recovery_approval_binding(
    record: ReplaceTransaction,
    decision: RecoveryDecision,
    snapshot: WindowsReplaceRecoverySnapshot,
    *,
    policy_version: str,
) -> tuple[dict[str, object], str]:
    """Build deterministic arguments/fingerprint for a separate file.recover approval."""
    if not isinstance(record, ReplaceTransaction) or not isinstance(decision, RecoveryDecision):
        raise TypeError("A validated transaction and classifier decision are required.")
    if not isinstance(snapshot, WindowsReplaceRecoverySnapshot):
        raise TypeError("A WindowsReplaceRecoverySnapshot is required.")
    if not isinstance(policy_version, str) or not policy_version or len(policy_version) > 128:
        raise ValueError("A valid workspace policy version is required.")
    if snapshot.closed:
        raise WindowsReplaceRecoveryExecutionError("Closed snapshots cannot be approved for recovery.")
    if snapshot.completeness is not ObservationCompleteness.COMPLETE:
        raise WindowsReplaceRecoveryExecutionError("Incomplete observations cannot be approved for recovery.")
    if snapshot.parent_identity_chain != record.parent_identity_chain:
        raise WindowsReplaceRecoveryExecutionError("Observed parent identity chain differs from the journal.")

    arguments: dict[str, object] = {
        "transaction_id": record.transaction_id,
        "action": decision.action.value,
        "workspace": record.workspace,
        "relative_path": record.relative_path,
        "parent_path": record.parent_path,
        "target_name": record.target_name,
        "stage_name": record.stage_name,
        "backup_name": record.backup_name,
        "journal_state": record.state.value,
        "policy_version": policy_version,
        "parent_identity_chain": list(record.parent_identity_chain),
        "original_identity": _identity_token(record.original_identity),
        "stage_identity": _identity_token(record.stage_identity),
        "backup_identity": _identity_token(record.backup_identity),
        "expected_old_sha256": record.expected_old_sha256,
        "expected_old_size_bytes": record.expected_old_size_bytes,
        "expected_new_sha256": record.expected_new_sha256,
        "expected_new_size_bytes": record.expected_new_size_bytes,
        "target_observation": _observation_binding(snapshot.target),
        "stage_observation": _observation_binding(snapshot.stage),
        "backup_observation": _observation_binding(snapshot.backup),
    }
    fingerprint = hashlib.sha256(
        canonicalize_arguments(arguments).encode("utf-8")
    ).hexdigest()
    return arguments, fingerprint


class WindowsReplaceRecoveryExecutor:
    """Execute only a fresh, exact recovery decision with a consumed approval."""

    _APPROVABLE_ACTIONS = frozenset({
        RecoveryAction.ABORT_NO_STAGE,
        RecoveryAction.REMOVE_EXACT_STAGE,
        RecoveryAction.MARK_BACKUP_PRESERVED,
        RecoveryAction.MARK_PUBLISHED,
        RecoveryAction.MARK_RESTORED,
        RecoveryAction.RESTORE_ORIGINAL_BACKUP,
    })

    def execute(
        self,
        journal: ReplaceTransactionJournal,
        record: ReplaceTransaction,
        parent: WindowsDirectoryChain,
        snapshot: WindowsReplaceRecoverySnapshot,
        decision: RecoveryDecision,
        *,
        consumed_approval: ApprovalRecord,
        expected_client_id: str,
        expected_session_id: str,
        expected_policy_version: str,
    ) -> WindowsReplaceRecoveryOutcome:
        if sys.platform != "win32":
            raise OSError("Windows replacement recovery is available only on Windows.")
        if not isinstance(journal, ReplaceTransactionJournal):
            raise TypeError("journal must be a ReplaceTransactionJournal.")
        if not isinstance(parent, WindowsDirectoryChain):
            raise TypeError("parent must be a held WindowsDirectoryChain.")
        if not isinstance(snapshot, WindowsReplaceRecoverySnapshot):
            raise TypeError("snapshot must be a WindowsReplaceRecoverySnapshot.")
        if not isinstance(decision, RecoveryDecision):
            raise TypeError("decision must come from classify_replace_recovery().")
        if decision.action not in self._APPROVABLE_ACTIONS:
            raise WindowsReplaceRecoveryExecutionError(
                f"Recovery action {decision.action.value} is not executable."
            )

        current_record = journal.get(record.transaction_id)
        if current_record != record:
            raise WindowsReplaceRecoveryExecutionError("Journal record changed after recovery preview.")
        parent._ensure_open()
        if parent.identity_chain != record.parent_identity_chain:
            raise WindowsReplaceRecoveryExecutionError("Held parent HANDLE chain changed.")
        if snapshot.parent_identity_chain != record.parent_identity_chain:
            raise WindowsReplaceRecoveryExecutionError("Snapshot parent HANDLE chain changed.")
        if snapshot.closed:
            raise WindowsReplaceRecoveryExecutionError("Closed namespace snapshots cannot be executed.")
        if snapshot.completeness is not ObservationCompleteness.COMPLETE:
            raise WindowsReplaceRecoveryExecutionError("Incomplete namespace observations cannot be executed.")

        fresh_decision = classify_replace_recovery(
            record,
            observed_parent_identity_chain=snapshot.parent_identity_chain,
            target=snapshot.target,
            stage=snapshot.stage,
            backup=snapshot.backup,
            observation_completeness=snapshot.completeness,
        )
        if fresh_decision != decision:
            raise WindowsReplaceRecoveryExecutionError("Recovery decision changed after approval preview.")

        arguments, fingerprint = recovery_approval_binding(
            record, decision, snapshot, policy_version=expected_policy_version
        )
        self._verify_consumed_approval(
            consumed_approval,
            arguments=arguments,
            fingerprint=fingerprint,
            record=record,
            expected_client_id=expected_client_id,
            expected_session_id=expected_session_id,
        )

        if decision.action is RecoveryAction.ABORT_NO_STAGE:
            if snapshot.target is None:
                raise WindowsReplaceRecoveryExecutionError("ABORT_NO_STAGE requires the original target.")
            abort_binding = {}
            if record.state is ReplaceState.STAGE_CLEANUP_PENDING:
                abort_binding = {
                    "stage_cleanup_identity": record.stage_identity,
                    "stage_absence_confirmed": True,
                }
            updated = journal.mark_aborted(
                record.transaction_id,
                original_identity=snapshot.target.identity,
                observed_old_sha256=snapshot.target.content_sha256,
                observed_old_size_bytes=snapshot.target.content_size_bytes,
                **abort_binding,
            )
            return WindowsReplaceRecoveryOutcome(
                record.transaction_id, decision.action, updated.state, decision.reason
            )

        if decision.action is RecoveryAction.MARK_BACKUP_PRESERVED:
            if (
                record.state is not ReplaceState.BACKUP_PRESERVE_PENDING
                or snapshot.target is not None
                or snapshot.backup is None
                or snapshot.backup.identity != record.original_identity
                or snapshot.backup.content_sha256 != record.expected_old_sha256
                or snapshot.backup.content_size_bytes != record.expected_old_size_bytes
            ):
                raise WindowsReplaceRecoveryExecutionError(
                    "MARK_BACKUP_PRESERVED requires the exact original at the backup name and an absent target."
                )
            updated = journal.mark_backup_preserved(
                record.transaction_id,
                backup_identity=snapshot.backup.identity,
                observed_old_sha256=snapshot.backup.content_sha256,
                observed_old_size_bytes=snapshot.backup.content_size_bytes,
                target_absence_confirmed=True,
            )
            return WindowsReplaceRecoveryOutcome(
                record.transaction_id, decision.action, updated.state, decision.reason
            )

        if decision.action is RecoveryAction.MARK_PUBLISHED:
            if snapshot.target is None:
                raise WindowsReplaceRecoveryExecutionError("MARK_PUBLISHED requires the verified target.")
            updated = journal.mark_published(
                record.transaction_id,
                published_identity=snapshot.target.identity,
                observed_sha256=snapshot.target.content_sha256,
                observed_size_bytes=snapshot.target.content_size_bytes,
            )
            return WindowsReplaceRecoveryOutcome(
                record.transaction_id, decision.action, updated.state, decision.reason
            )

        if decision.action is RecoveryAction.MARK_RESTORED:
            if snapshot.target is None:
                raise WindowsReplaceRecoveryExecutionError("MARK_RESTORED requires the restored target.")
            updated = journal.mark_restored(
                record.transaction_id,
                restored_target_identity=snapshot.target.identity,
                observed_old_sha256=snapshot.target.content_sha256,
                observed_old_size_bytes=snapshot.target.content_size_bytes,
                backup_absence_confirmed=snapshot.backup is None,
                stage_absence_confirmed=snapshot.stage is None,
            )
            return WindowsReplaceRecoveryOutcome(
                record.transaction_id, decision.action, updated.state, decision.reason
            )

        if decision.action is RecoveryAction.REMOVE_EXACT_STAGE:
            return self._remove_exact_stage(journal, record, parent, snapshot, decision)

        if decision.action is RecoveryAction.RESTORE_ORIGINAL_BACKUP:
            return self._restore_original_backup(journal, record, parent, snapshot, decision)

        raise WindowsReplaceRecoveryExecutionError("Unsupported recovery action.")

    @staticmethod
    def _verify_consumed_approval(
        approval: ApprovalRecord,
        *,
        arguments: dict[str, object],
        fingerprint: str,
        record: ReplaceTransaction,
        expected_client_id: str,
        expected_session_id: str,
    ) -> None:
        if not isinstance(approval, ApprovalRecord):
            raise TypeError("A consumed ApprovalRecord is required.")
        if (
            approval.state is not ApprovalState.CONSUMED
            or approval.operation != "file.recover"
            or approval.workspace != record.workspace
            or approval.client_id != expected_client_id
            or approval.session_id != expected_session_id
            or approval.arguments != arguments
            or approval.resource_fingerprint != fingerprint
        ):
            raise WindowsReplaceRecoveryExecutionError(
                "Recovery approval is not consumed or does not match this exact recovery action."
            )

    def _remove_exact_stage(
        self,
        journal: ReplaceTransactionJournal,
        record: ReplaceTransaction,
        parent: WindowsDirectoryChain,
        snapshot: WindowsReplaceRecoverySnapshot,
        decision: RecoveryDecision,
    ) -> WindowsReplaceRecoveryOutcome:
        stage_file = snapshot.stage_file
        if stage_file is None or record.stage_identity is None:
            raise WindowsReplaceRecoveryExecutionError("The exact journalled stage HANDLE is unavailable.")
        if stage_file.observation.identity != record.stage_identity:
            raise WindowsReplaceRecoveryExecutionError("Stage HANDLE identity differs from the journal.")

        # Persist cleanup intent before setting disposition. A crash after this
        # point is classifiable: the stage is either still present or confirmed absent.
        if record.state is not ReplaceState.STAGE_CLEANUP_PENDING:
            record = journal.mark_stage_cleanup_pending(
                record.transaction_id,
                stage_identity=record.stage_identity,
            )

        try:
            stage_file.mark_delete()
        except OSError as exc:
            raise WindowsReplaceRecoveryExecutionError(
                "Exact stage HANDLE cleanup failed; the durable cleanup-pending state is retained."
            ) from exc

        snapshot.close()
        with observe_replace_namespace(parent, record) as after:
            if after.completeness is not ObservationCompleteness.COMPLETE:
                raise WindowsReplaceRecoveryExecutionError(
                    "Stage cleanup ran, but post-cleanup namespace observation is incomplete."
                )
            if after.stage is not None:
                raise WindowsReplaceRecoveryExecutionError(
                    "Stage name remains after exact-HANDLE cleanup; manual review is required."
                )

            if (
                after.target is not None
                and after.target.identity == record.original_identity
                and after.target.content_sha256 == record.expected_old_sha256
                and after.target.content_size_bytes == record.expected_old_size_bytes
                and after.backup is None
            ):
                if record.backup_identity is None:
                    updated = journal.mark_aborted(
                        record.transaction_id,
                        original_identity=after.target.identity,
                        observed_old_sha256=after.target.content_sha256,
                        observed_old_size_bytes=after.target.content_size_bytes,
                        stage_cleanup_identity=record.stage_identity,
                        stage_absence_confirmed=True,
                    )
                else:
                    updated = journal.mark_restored(
                        record.transaction_id,
                        restored_target_identity=after.target.identity,
                        observed_old_sha256=after.target.content_sha256,
                        observed_old_size_bytes=after.target.content_size_bytes,
                        backup_absence_confirmed=True,
                        stage_absence_confirmed=True,
                    )
                return WindowsReplaceRecoveryOutcome(
                    record.transaction_id, decision.action, updated.state, decision.reason
                )

            if (
                after.target is not None
                or after.backup is None
                or after.backup.identity != record.original_identity
                or after.backup.content_sha256 != record.expected_old_sha256
                or after.backup.content_size_bytes != record.expected_old_size_bytes
            ):
                journal.mark_recovery_required(
                    record.transaction_id,
                    reason=ReplaceReason.BACKUP_IDENTITY_MISMATCH,
                )
                raise WindowsReplaceRecoveryExecutionError(
                    "Original backup changed during stage cleanup; journal is quarantined."
                )

            # Keep STAGE_CLEANUP_PENDING. A fresh classification can now authorize
            # restoration of the original backup as a separate one-time action.
            return WindowsReplaceRecoveryOutcome(
                record.transaction_id,
                decision.action,
                ReplaceState.STAGE_CLEANUP_PENDING,
                "Exact stage removed; original backup remains preserved for a separate approved restore.",
            )

    def _restore_original_backup(
        self,
        journal: ReplaceTransactionJournal,
        record: ReplaceTransaction,
        parent: WindowsDirectoryChain,
        snapshot: WindowsReplaceRecoverySnapshot,
        decision: RecoveryDecision,
    ) -> WindowsReplaceRecoveryOutcome:
        backup_file = snapshot.backup_file
        if backup_file is None or snapshot.target is not None or snapshot.stage is not None:
            raise WindowsReplaceRecoveryExecutionError(
                "Restoration requires an exact backup HANDLE and confirmed-absent target/stage names."
            )
        if (
            backup_file.observation.identity != record.original_identity
            or backup_file.observation.content_sha256 != record.expected_old_sha256
            or backup_file.observation.content_size_bytes != record.expected_old_size_bytes
        ):
            raise WindowsReplaceRecoveryExecutionError("Backup HANDLE does not match the original identity/content.")

        try:
            backup_file.rename_no_replace(parent, record.target_name)
        except OSError as exc:
            raise WindowsReplaceRecoveryExecutionError(
                "Original backup could not be restored without replacing an existing target."
            ) from exc

        snapshot.close()
        with observe_replace_namespace(parent, record) as after:
            if after.completeness is not ObservationCompleteness.COMPLETE:
                raise WindowsReplaceRecoveryExecutionError(
                    "Backup rename completed, but restored namespace verification is incomplete."
                )
            if (
                after.target is None
                or after.target.identity != record.original_identity
                or after.target.content_sha256 != record.expected_old_sha256
                or after.target.content_size_bytes != record.expected_old_size_bytes
                or after.stage is not None
                or after.backup is not None
            ):
                journal.mark_recovery_required(
                    record.transaction_id,
                    reason=ReplaceReason.JOURNAL_INCONSISTENT,
                )
                raise WindowsReplaceRecoveryExecutionError(
                    "Restored namespace did not verify; journal is quarantined."
                )

            updated = journal.mark_restored(
                record.transaction_id,
                restored_target_identity=after.target.identity,
                observed_old_sha256=after.target.content_sha256,
                observed_old_size_bytes=after.target.content_size_bytes,
                backup_absence_confirmed=True,
                stage_absence_confirmed=True,
            )
            return WindowsReplaceRecoveryOutcome(
                record.transaction_id, decision.action, updated.state, decision.reason
            )
