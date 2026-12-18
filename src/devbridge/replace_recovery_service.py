"""Application orchestration for separately approved replacement recovery.

This service is exposed only when a workspace explicitly grants both file.replace
and file.recover. It owns the prepare -> trusted approval -> fresh observation ->
one-time consume -> executor flow. It never accepts file identities or recovery
actions from model arguments.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from devbridge.approval_service import ApprovalContext, ApprovalService
from devbridge.approvals import ApprovalRecord, ApprovalState, ApprovalStore
from devbridge.authorization import WorkspaceOperation, WorkspacePolicy
from devbridge.errors import DomainError, ErrorCode
from devbridge.identity import LocalIdentityProvider, RequestContext
from devbridge.replace_journal import ReplaceTransaction, ReplaceTransactionJournal
from devbridge.replace_recovery import (
    RecoveryAction,
    RecoveryDecision,
    classify_replace_recovery,
)
from devbridge.windows_approval_ipc import ApprovalPresentation
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain
from devbridge.windows_replace_recovery_executor import (
    WindowsReplaceRecoveryExecutionError,
    WindowsReplaceRecoveryExecutor,
    WindowsReplaceRecoveryOutcome,
    recovery_approval_binding,
)
from devbridge.windows_replace_recovery_observer import (
    WindowsReplaceRecoverySnapshot,
    observe_replace_namespace,
)
from devbridge.workspaces import WorkspaceRegistry

MAX_PENDING_RECOVERY_APPROVALS = 128

_APPROVABLE_ACTIONS = frozenset({
    RecoveryAction.ABORT_NO_STAGE,
    RecoveryAction.REMOVE_EXACT_STAGE,
    RecoveryAction.MARK_BACKUP_PRESERVED,
    RecoveryAction.MARK_PUBLISHED,
    RecoveryAction.MARK_RESTORED,
    RecoveryAction.RESTORE_ORIGINAL_BACKUP,
})


class ReplaceRecoveryApplicationError(RuntimeError):
    """A recovery approval or execution did not complete safely."""


@dataclass(frozen=True, slots=True)
class RecoveryApprovalResponse:
    request_id: str | None
    state: ApprovalState | None
    action: RecoveryAction
    target: str
    effect: str
    preview: str
    impact: str
    expires_at: float | None


@dataclass(frozen=True, slots=True)
class RecoveryCommitResponse:
    transaction_id: str
    approval_request_id: str
    workspace: str
    relative_path: str
    action: RecoveryAction
    resulting_state: str
    reason: str


@dataclass(frozen=True, slots=True)
class _PendingRecovery:
    record: ReplaceTransaction
    client_id: str
    session_id: str
    workspace: str
    policy_version: str
    action: RecoveryAction
    arguments: dict[str, object]
    resource_fingerprint: str
    expires_at: float


class ReplaceRecoveryApplicationService:
    """Coordinate fresh observation, trusted recovery approval and exact execution."""

    def __init__(
        self,
        *,
        identity_provider: LocalIdentityProvider,
        policy: WorkspacePolicy,
        registry: WorkspaceRegistry,
        approval_service: ApprovalService,
        approval_store: ApprovalStore,
        journal: ReplaceTransactionJournal,
        executor: WindowsReplaceRecoveryExecutor | None = None,
        clock=time.time,
    ) -> None:
        self._identity = identity_provider
        self._policy = policy
        self._registry = registry
        self._approval_service = approval_service
        self._approval_store = approval_store
        self._journal = journal
        self._executor = executor or WindowsReplaceRecoveryExecutor()
        self._clock = clock
        self._lock = threading.Lock()
        self._pending: dict[str, _PendingRecovery] = {}
        self._approval_slots_in_flight = 0
        self._closed = False

    def list_recovery_candidates(
        self,
        *,
        request_context: RequestContext,
        workspace: str,
    ) -> tuple[dict[str, object], ...]:
        """List journalled recovery candidates for one explicitly authorized workspace."""
        self._require_open()
        self._identity.require_active(request_context)
        registered = self._registry.get(workspace)
        self._authorize(request_context, registered.name)
        return tuple(
            {
                "transaction_id": record.transaction_id,
                "workspace": record.workspace,
                "path": record.relative_path,
                "state": record.state.value,
                "recovery_reason": record.recovery_reason,
                "created_at": record.created_at,
                "updated_at": record.updated_at,
            }
            for record in self._journal.list_recovery_candidates()
            if record.workspace == registered.name
        )

    def prepare_and_request_approval(
        self,
        *,
        request_context: RequestContext,
        transaction_id: str,
    ) -> RecoveryApprovalResponse:
        """Classify one journalled transaction and request approval for its exact action."""
        self._require_open()
        self._identity.require_active(request_context)
        if not isinstance(transaction_id, str) or not transaction_id or len(transaction_id) > 128:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "A valid replacement transaction ID is required.")

        try:
            record = self._journal.get(transaction_id)
        except Exception as exc:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "The replacement transaction was not found.") from exc

        registered = self._registry.get(record.workspace)
        self._authorize(request_context, registered.name)
        policy_version = self._policy.policy_version_for(request_context)

        parent = self._open_parent_chain(registered.root, record)
        try:
            with observe_replace_namespace(parent, record) as snapshot:
                decision = self._classify(record, snapshot)
                target, effect, preview, impact = self._presentation(record, decision, snapshot)
                if decision.action not in _APPROVABLE_ACTIONS:
                    return RecoveryApprovalResponse(
                        request_id=None,
                        state=None,
                        action=decision.action,
                        target=target,
                        effect=effect,
                        preview=preview,
                        impact=impact,
                        expires_at=None,
                    )
                arguments, fingerprint = recovery_approval_binding(
                    record,
                    decision,
                    snapshot,
                    policy_version=policy_version,
                )
        finally:
            parent.close()

        context = ApprovalContext.from_local_request(
            self._identity,
            request_context,
            registered.name,
        )
        with self._lock:
            self._purge_expired_locked()
            if len(self._pending) + self._approval_slots_in_flight >= MAX_PENDING_RECOVERY_APPROVALS:
                raise DomainError(
                    ErrorCode.RESOURCE_LIMIT,
                    "Too many recovery approvals are awaiting commit.",
                )
            self._approval_slots_in_flight += 1

        approval: ApprovalRecord | None = None
        binding_valid = False
        try:
            approval = self._approval_service.request(
                context=context,
                operation="file.recover",
                arguments=arguments,
                resource_fingerprint=fingerprint,
                presentation=ApprovalPresentation(
                    target=target,
                    effect=effect,
                    preview=preview,
                    impact=impact,
                ),
            )
            if (
                approval.client_id != context.client_id
                or approval.session_id != context.session_id
                or approval.workspace != registered.name
                or approval.operation != "file.recover"
                or approval.arguments != arguments
                or approval.resource_fingerprint != fingerprint
            ):
                raise ReplaceRecoveryApplicationError(
                    "Trusted approval result does not match the server-owned recovery preview."
                )
            binding_valid = True
        finally:
            with self._lock:
                self._approval_slots_in_flight -= 1
                if (
                    not self._closed
                    and binding_valid
                    and approval is not None
                    and approval.state is ApprovalState.APPROVED
                ):
                    self._pending[approval.request_id] = _PendingRecovery(
                        record=record,
                        client_id=context.client_id,
                        session_id=context.session_id,
                        workspace=registered.name,
                        policy_version=policy_version,
                        action=decision.action,
                        arguments=arguments,
                        resource_fingerprint=fingerprint,
                        expires_at=approval.expires_at,
                    )

        assert approval is not None
        with self._lock:
            closed_during_approval = self._closed
        if closed_during_approval:
            if (
                approval.state is ApprovalState.APPROVED
                and approval.client_id == context.client_id
                and approval.session_id == context.session_id
                and approval.workspace == context.workspace
            ):
                try:
                    self._approval_store.invalidate_approved(
                        approval.request_id,
                        client_id=context.client_id,
                        session_id=context.session_id,
                        workspace=context.workspace,
                        reason="resource_changed",
                    )
                except Exception:
                    pass
            raise DomainError(
                ErrorCode.PERMISSION_DENIED,
                "Recovery application service closed during approval.",
            )
        return RecoveryApprovalResponse(
            request_id=approval.request_id,
            state=approval.state,
            action=decision.action,
            target=target,
            effect=effect,
            preview=preview,
            impact=impact,
            expires_at=approval.expires_at,
        )

    def commit_approved(
        self,
        *,
        request_context: RequestContext,
        request_id: str,
    ) -> RecoveryCommitResponse:
        """Commit recovery under the exact workspace recovery-grant lease."""
        self._require_open()
        self._identity.require_active(request_context)
        if not isinstance(request_id, str) or not request_id or len(request_id) > 128:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "A valid recovery approval request ID is required.")
        with self._lock:
            entry = self._pending.get(request_id)
            if (
                entry is None
                or entry.client_id != request_context.principal_id
                or entry.session_id != request_context.session_id
            ):
                raise DomainError(
                    ErrorCode.APPROVAL_INVALID,
                    "No approved recovery preview is available for this requester.",
                )
            workspace = entry.workspace
        action = lambda: self._commit_approved_under_identity_lease(
            request_context=request_context,
            request_id=request_id,
        )
        if request_context.transport.value == "authenticated_client":
            lease = getattr(self._identity, "run_if_workspace_operation_active", None)
            if not callable(lease):
                raise DomainError(
                    ErrorCode.PERMISSION_DENIED,
                    "Authenticated recovery commit leases are unavailable.",
                )
            # The callback rechecks both file.replace and file.recover while this
            # registry transaction prevents either grant from changing.
            return lease(
                request_context,
                workspace,
                WorkspaceOperation.FILE_RECOVER.value,
                action,
            )
        return action()

    def _commit_approved_under_identity_lease(
        self,
        *,
        request_context: RequestContext,
        request_id: str,
    ) -> RecoveryCommitResponse:
        """Re-observe, consume one exact approval, then execute its approved recovery action."""
        self._require_open()
        self._identity.require_active(request_context)
        if not isinstance(request_id, str) or not request_id or len(request_id) > 128:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "A valid recovery approval request ID is required.")

        with self._lock:
            entry = self._pending.get(request_id)
            if entry is None:
                raise DomainError(
                    ErrorCode.APPROVAL_INVALID,
                    "No approved recovery preview is available for this request.",
                )
            if (
                entry.client_id != request_context.principal_id
                or entry.session_id != request_context.session_id
            ):
                raise DomainError(
                    ErrorCode.APPROVAL_INVALID,
                    "The approved recovery preview belongs to a different requester context.",
                )
            if self._clock() >= entry.expires_at:
                del self._pending[request_id]
                raise DomainError(ErrorCode.APPROVAL_INVALID, "The recovery approval has expired.")
            del self._pending[request_id]

        try:
            registered = self._registry.get(entry.workspace)
        except DomainError:
            self._invalidate(entry, request_id, "workspace_changed")
            raise
        try:
            self._authorize(request_context, registered.name)
        except DomainError:
            self._invalidate(entry, request_id, "authorization_denied")
            raise
        if self._policy.policy_version_for(request_context) != entry.policy_version:
            self._invalidate(entry, request_id, "policy_changed")
            raise DomainError(ErrorCode.APPROVAL_INVALID, "Workspace policy changed; a new recovery approval is required.")

        try:
            current_record = self._journal.get(entry.record.transaction_id)
        except Exception as exc:
            self._invalidate(entry, request_id, "resource_changed")
            raise DomainError(ErrorCode.APPROVAL_INVALID, "The recovery journal record is unavailable.") from exc
        if current_record != entry.record:
            self._invalidate(entry, request_id, "resource_changed")
            raise DomainError(ErrorCode.APPROVAL_INVALID, "The recovery journal changed; a new approval is required.")

        try:
            parent = self._open_parent_chain(registered.root, current_record)
        except Exception as exc:
            self._invalidate(entry, request_id, "resource_changed")
            raise DomainError(
                ErrorCode.APPROVAL_INVALID,
                "The recovery parent directory changed; a new approval is required.",
            ) from exc
        snapshot: WindowsReplaceRecoverySnapshot | None = None
        approval_consumed = False
        try:
            snapshot = observe_replace_namespace(parent, current_record)
            decision = self._classify(current_record, snapshot)
            arguments, fingerprint = recovery_approval_binding(
                current_record,
                decision,
                snapshot,
                policy_version=entry.policy_version,
            )
            if self._policy.policy_version_for(request_context) != entry.policy_version:
                self._invalidate(entry, request_id, "policy_changed")
                raise DomainError(
                    ErrorCode.APPROVAL_INVALID,
                    "Workspace policy changed; a new recovery approval is required.",
                )
            if (
                decision.action is not entry.action
                or arguments != entry.arguments
                or fingerprint != entry.resource_fingerprint
            ):
                self._invalidate(entry, request_id, "resource_changed")
                raise DomainError(
                    ErrorCode.APPROVAL_INVALID,
                    "The recovery target or transaction changed after approval; request a new approval.",
                )

            try:
                consumed = self._approval_store.consume(
                    request_id,
                    client_id=entry.client_id,
                    session_id=entry.session_id,
                    workspace=entry.workspace,
                    operation="file.recover",
                    arguments=arguments,
                    resource_fingerprint=fingerprint,
                )
            except Exception as exc:
                raise DomainError(
                    ErrorCode.APPROVAL_INVALID,
                    "The recovery approval could not be consumed.",
                ) from exc
            if consumed.state is not ApprovalState.CONSUMED:
                self._invalidate(entry, request_id, "resource_changed")
                raise DomainError(ErrorCode.APPROVAL_INVALID, "The recovery approval was not consumed.")
            approval_consumed = True

            outcome = self._executor.execute(
                self._journal,
                current_record,
                parent,
                snapshot,
                decision,
                consumed_approval=consumed,
                expected_client_id=entry.client_id,
                expected_session_id=entry.session_id,
                expected_policy_version=entry.policy_version,
            )
            return RecoveryCommitResponse(
                transaction_id=outcome.transaction_id,
                approval_request_id=request_id,
                workspace=entry.workspace,
                relative_path=current_record.relative_path,
                action=outcome.action,
                resulting_state=outcome.resulting_state.value,
                reason=outcome.reason,
            )
        except DomainError:
            if not approval_consumed:
                self._invalidate(entry, request_id, "resource_changed")
            raise
        except Exception as exc:
            if not approval_consumed:
                self._invalidate(entry, request_id, "resource_changed")
            try:
                state = self._journal.get(current_record.transaction_id).state.value
            except Exception:
                state = "unavailable"
            raise ReplaceRecoveryApplicationError(
                f"Approved recovery did not complete cleanly; inspect journal state '{state}' before retrying."
            ) from exc
        finally:
            if snapshot is not None:
                snapshot.close()
            parent.close()

    def _classify(
        self,
        record: ReplaceTransaction,
        snapshot: WindowsReplaceRecoverySnapshot,
    ) -> RecoveryDecision:
        return classify_replace_recovery(
            record,
            observed_parent_identity_chain=snapshot.parent_identity_chain,
            target=snapshot.target,
            stage=snapshot.stage,
            backup=snapshot.backup,
            observation_completeness=snapshot.completeness,
        )

    def _authorize(self, request_context: RequestContext, workspace: str) -> None:
        self._policy.authorize_operations(
            request_context,
            workspace,
            (WorkspaceOperation.FILE_REPLACE, WorkspaceOperation.FILE_RECOVER),
        )

    @staticmethod
    def _open_parent_chain(root, record: ReplaceTransaction) -> WindowsDirectoryChain:
        parent = WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True)
        try:
            for component in filter(None, record.parent_path.split("/")):
                parent.descend(component)
            if parent.identity_chain != record.parent_identity_chain:
                raise ReplaceRecoveryApplicationError(
                    "Workspace parent HANDLE identity chain differs from the transaction journal."
                )
            return parent
        except BaseException:
            parent.close()
            raise

    @staticmethod
    def _presentation(record, decision, snapshot) -> tuple[str, str, str, str]:
        target = f"{record.workspace}/{record.relative_path}"
        actions = {
            RecoveryAction.ABORT_NO_STAGE: (
                "Abort the unfinished replacement",
                "Only the transaction journal will be updated; the original file remains unchanged.",
                "No file content will be changed. The incomplete transaction will be marked ABORTED.",
            ),
            RecoveryAction.REMOVE_EXACT_STAGE: (
                "Remove the exact temporary replacement file",
                "Only the temporary file with this transaction's recorded file identity will be deleted.",
                "The original file or preserved backup is not deleted or overwritten.",
            ),
            RecoveryAction.RESTORE_ORIGINAL_BACKUP: (
                "Restore the original file from its backup",
                "The original backup will be renamed to the target only if the target name is still empty.",
                "An existing target will never be overwritten. The backup is retained until restoration verifies.",
            ),
            RecoveryAction.MARK_BACKUP_PRESERVED: (
                "Confirm the original is safely preserved as backup",
                "Only the transaction journal will be updated; the original file is already at the recorded backup name.",
                "No file content is changed. A separate approval is required for the next recovery step.",
            ),
            RecoveryAction.MARK_PUBLISHED: (
                "Reconcile the already-published replacement",
                "Only the transaction journal will be updated; no filesystem mutation will occur.",
                "The new target and original backup were already verified by file identity and content hash.",
            ),
            RecoveryAction.MARK_RESTORED: (
                "Reconcile the already-restored original file",
                "Only the transaction journal will be updated; no filesystem mutation will occur.",
                "The original target is already verified and the stage/backup names are absent.",
            ),
        }
        if decision.action in actions:
            effect, preview, impact = actions[decision.action]
        elif decision.action is RecoveryAction.KEEP_PUBLISHED:
            effect = "Keep the verified published file"
            preview = "No filesystem or journal mutation is required."
            impact = "The original backup remains preserved."
        elif decision.action is RecoveryAction.NO_ACTION:
            effect = "No recovery action required"
            preview = "The transaction is already in a verified terminal state."
            impact = "No files will be changed."
        else:
            effect = "Manual review required"
            preview = decision.reason
            impact = "No automatic recovery action is available for this state."
        old_short = record.expected_old_sha256[:12]
        new_short = record.expected_new_sha256[:12]
        preview = (
            f"{preview}\nOriginal SHA-256: {old_short}…; replacement SHA-256: {new_short}…"
        )
        return target, effect, preview, impact

    def _invalidate(self, entry: _PendingRecovery, request_id: str, reason: str) -> None:
        try:
            self._approval_store.invalidate_approved(
                request_id,
                client_id=entry.client_id,
                session_id=entry.session_id,
                workspace=entry.workspace,
                reason=reason,
            )
        except Exception:
            # No mutation is attempted after a failed revalidation, even if
            # invalidating the persisted approval itself is unavailable.
            pass

    def _purge_expired_locked(self) -> None:
        now = self._clock()
        expired = [
            request_id for request_id, entry in self._pending.items()
            if now >= entry.expires_at
        ]
        for request_id in expired:
            del self._pending[request_id]

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            pending = tuple(self._pending.items())
            self._pending.clear()
        for request_id, entry in pending:
            self._invalidate(entry, request_id, "resource_changed")

    def _require_open(self) -> None:
        if self._closed:
            raise DomainError(ErrorCode.PERMISSION_DENIED, "Recovery application service is closed.")
