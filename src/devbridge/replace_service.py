"""Application orchestration for approval-gated, journalled file replacement."""
from __future__ import annotations

import hashlib
import secrets
import threading
import time
from dataclasses import dataclass

from devbridge.approval_service import ApprovalContext, ApprovalService
from devbridge.approvals import ApprovalRecord, ApprovalState, ApprovalStore
from devbridge.authorization import WorkspaceOperation, WorkspacePolicy
from devbridge.commit_validation import CommitValidationService
from devbridge.create_journal import CreateFileIdentity
from devbridge.errors import DomainError, ErrorCode
from devbridge.file_preview import FilePreviewService, PreparedFileOperation
from devbridge.identity import LocalIdentityProvider, RequestContext
from devbridge.replace_journal import MAX_REPLACE_BYTES, ReplaceState, ReplaceTransactionJournal
from devbridge.windows_journalled_replace import WindowsJournalledReplaceAdapter
from devbridge.workspaces import WorkspaceRegistry

MAX_APPROVED_REPLACE_PREVIEWS = 128
STAGE_PREFIX = ".__devbridge_replace_stage__"
BACKUP_PREFIX = ".__devbridge_replace_backup__"


class ReplaceApplicationError(RuntimeError):
    """A consumed approval could not complete its journalled replacement transaction."""

    def __init__(
        self,
        message: str,
        *,
        transaction_id: str | None = None,
        journal_state: str | None = None,
    ) -> None:
        super().__init__(message)
        self.transaction_id = transaction_id
        self.journal_state = journal_state


@dataclass(frozen=True, slots=True)
class ReplaceApprovalResponse:
    request_id: str
    state: ApprovalState
    target: str
    effect: str
    preview: str
    impact: str
    expires_at: float


@dataclass(frozen=True, slots=True)
class ReplaceCommitResponse:
    transaction_id: str
    approval_request_id: str
    workspace: str
    relative_path: str
    backup_relative_path: str
    size_bytes: int
    sha256: str
    original_sha256: str


@dataclass(frozen=True, slots=True)
class _ApprovedPreview:
    prepared: PreparedFileOperation
    client_id: str
    session_id: str
    workspace: str
    expires_at: float


class ReplaceApplicationService:
    """Coordinate preview -> trusted approval -> revalidation -> journalled replacement."""

    def __init__(
        self,
        *,
        identity_provider: LocalIdentityProvider,
        policy: WorkspacePolicy,
        registry: WorkspaceRegistry,
        previews: FilePreviewService,
        approval_service: ApprovalService,
        approval_store: ApprovalStore,
        commit_validation: CommitValidationService,
        journal: ReplaceTransactionJournal,
        adapter: WindowsJournalledReplaceAdapter | None = None,
        clock=time.time,
    ) -> None:
        self._identity = identity_provider
        self._policy = policy
        self._registry = registry
        self._previews = previews
        self._approval_service = approval_service
        self._approval_store = approval_store
        self._commit_validation = commit_validation
        self._journal = journal
        self._adapter = adapter or WindowsJournalledReplaceAdapter()
        self._clock = clock
        self._lock = threading.Lock()
        self._approved: dict[str, _ApprovedPreview] = {}
        self._approval_slots_in_flight = 0
        self._closed = False

    def prepare_and_request_approval(
        self,
        *,
        request_context: RequestContext,
        workspace: str,
        relative_path: str,
        content: str,
    ) -> ReplaceApprovalResponse:
        self._require_open()
        self._identity.require_active(request_context)
        registered = self._registry.get(workspace)
        self._policy.authorize(request_context, registered.name, WorkspaceOperation.FILE_REPLACE)
        prepared = self._previews.prepare_replace(
            registered.name,
            relative_path,
            content,
            policy_version=self._policy.policy_version_for(request_context),
        )
        context = ApprovalContext.from_local_request(
            self._identity,
            request_context,
            registered.name,
        )

        with self._lock:
            self._purge_expired_locked()
            if len(self._approved) + self._approval_slots_in_flight >= MAX_APPROVED_REPLACE_PREVIEWS:
                raise DomainError(
                    ErrorCode.RESOURCE_LIMIT,
                    "Too many approved replace previews are awaiting commit.",
                )
            self._approval_slots_in_flight += 1

        record: ApprovalRecord | None = None
        binding_valid = False
        try:
            record = self._approval_service.request_prepared(
                context=context,
                prepared=prepared,
            )
            if (
                record.client_id != context.client_id
                or record.session_id != context.session_id
                or record.workspace != registered.name
                or record.operation != "file.replace"
                or record.arguments != prepared.approval_arguments()
                or record.resource_fingerprint != prepared.resource_fingerprint
            ):
                raise ReplaceApplicationError(
                    "Approval result does not match the server-owned replace preview."
                )
            binding_valid = True
        finally:
            with self._lock:
                self._approval_slots_in_flight -= 1
                if (
                    not self._closed
                    and binding_valid
                    and record is not None
                    and record.state is ApprovalState.APPROVED
                ):
                    self._approved[record.request_id] = _ApprovedPreview(
                        prepared=prepared,
                        client_id=context.client_id,
                        session_id=context.session_id,
                        workspace=registered.name,
                        expires_at=record.expires_at,
                    )

        assert record is not None
        with self._lock:
            closed_during_approval = self._closed
        if closed_during_approval:
            if (
                record.state is ApprovalState.APPROVED
                and record.client_id == context.client_id
                and record.session_id == context.session_id
                and record.workspace == registered.name
            ):
                self._invalidate_record(record, "resource_changed")
            raise DomainError(
                ErrorCode.PERMISSION_DENIED,
                "Replace application service closed during approval.",
            )
        return ReplaceApprovalResponse(
            request_id=record.request_id,
            state=record.state,
            target=prepared.presentation_target,
            effect=prepared.presentation_effect,
            preview=prepared.presentation_preview,
            impact=prepared.presentation_impact,
            expires_at=record.expires_at,
        )

    def commit_approved(
        self,
        *,
        request_context: RequestContext,
        request_id: str,
    ) -> ReplaceCommitResponse:
        """Commit under an identity lease and the exact current workspace grant."""
        self._identity.require_active(request_context)
        if not isinstance(request_id, str) or not request_id or len(request_id) > 128:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "A valid replace approval request ID is required.")
        with self._lock:
            entry = self._approved.get(request_id)
            if (
                entry is None
                or entry.client_id != request_context.principal_id
                or entry.session_id != request_context.session_id
            ):
                raise DomainError(
                    ErrorCode.APPROVAL_INVALID,
                    "No approved preview is available for this requester.",
                )
            workspace = entry.workspace
        return self._commit_validation.run_with_identity_lease(
            request_context,
            lambda: self._commit_approved_under_identity_lease(
                request_context=request_context,
                request_id=request_id,
            ),
            workspace=workspace,
            operation=WorkspaceOperation.FILE_REPLACE,
        )

    def _commit_approved_under_identity_lease(
        self,
        *,
        request_context: RequestContext,
        request_id: str,
    ) -> ReplaceCommitResponse:
        self._require_open()
        self._identity.require_active(request_context)
        if not isinstance(request_id, str) or not request_id or len(request_id) > 128:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "A valid replace approval request ID is required.")

        with self._lock:
            entry = self._approved.get(request_id)
            if entry is None:
                raise DomainError(
                    ErrorCode.APPROVAL_INVALID,
                    "No approved replace preview is available for this request.",
                )
            if (
                entry.client_id != request_context.principal_id
                or entry.session_id != request_context.session_id
            ):
                raise DomainError(
                    ErrorCode.APPROVAL_INVALID,
                    "The approved replace preview belongs to a different requester context.",
                )
            if self._clock() >= entry.expires_at:
                del self._approved[request_id]
                raise DomainError(ErrorCode.APPROVAL_INVALID, "The approved replace preview has expired.")
            del self._approved[request_id]

        prepared = entry.prepared
        authorization = self._commit_validation.consume_approved_prepared(
            request_context=request_context,
            prepared=prepared,
            request_id=request_id,
        )
        if authorization.record.state is not ApprovalState.CONSUMED:
            raise DomainError(ErrorCode.APPROVAL_INVALID, "The replace approval was not consumed.")

        arguments = prepared.approval_arguments()
        expected_keys = {
            "path",
            "content",
            "expected_old_sha256",
            "expected_old_size_bytes",
            "expected_original_handle_identity",
            "expected_parent_handle_identities",
        }
        if set(arguments) != expected_keys:
            raise ReplaceApplicationError("Prepared replace arguments do not match the expected schema.")
        if arguments["path"] != prepared.relative_path:
            raise ReplaceApplicationError("Prepared replace path differs from its immutable preview.")

        content_text = arguments["content"]
        old_hash = arguments["expected_old_sha256"]
        old_size = arguments["expected_old_size_bytes"]
        original_token = arguments["expected_original_handle_identity"]
        parent_identities = arguments["expected_parent_handle_identities"]
        if (
            not isinstance(content_text, str)
            or not isinstance(old_hash, str)
            or len(old_hash) != 64
            or any(ch not in "0123456789abcdef" for ch in old_hash)
            or isinstance(old_size, bool)
            or not isinstance(old_size, int)
            or old_size < 0
            or old_size > MAX_REPLACE_BYTES
            or not isinstance(original_token, str)
            or not isinstance(parent_identities, list)
            or tuple(parent_identities) != prepared.parent_handle_identities
        ):
            raise ReplaceApplicationError("Prepared replace identity, size, hash or parent binding is invalid.")
        try:
            volume_hex, file_id_hex = original_token.split(":", 1)
            if len(volume_hex) != 16 or len(file_id_hex) != 32:
                raise ValueError("invalid identity token")
            original_identity = CreateFileIdentity(int(volume_hex, 16), file_id_hex)
        except (ValueError, TypeError) as exc:
            raise ReplaceApplicationError(
                "Prepared replace does not contain a valid native original HANDLE identity."
            ) from exc

        content = content_text.encode("utf-8")
        if len(content) > 8 * 1024:
            raise ReplaceApplicationError("Approved replacement content exceeds the 8 KiB limit.")
        content_digest = hashlib.sha256(content).hexdigest()
        registered = self._registry.get(prepared.workspace)
        stage_name = STAGE_PREFIX + secrets.token_hex(16)
        backup_name = BACKUP_PREFIX + secrets.token_hex(16)
        try:
            transaction = self._journal.create(
                workspace=registered.name,
                relative_path=prepared.relative_path,
                stage_name=stage_name,
                backup_name=backup_name,
                parent_identity_chain=prepared.parent_handle_identities,
                original_identity=original_identity,
                expected_old_sha256=old_hash,
                expected_old_size_bytes=old_size,
                expected_new_sha256=content_digest,
                expected_new_size_bytes=len(content),
            )
        except Exception as exc:
            raise ReplaceApplicationError(
                "Approval was consumed, but the replacement transaction could not be journalled; no file operation was started."
            ) from exc

        try:
            result = self._adapter.replace(
                registered.root,
                transaction.transaction_id,
                content,
                journal=self._journal,
            )
        except Exception as exc:
            try:
                state = self._journal.get(transaction.transaction_id).state.value
            except Exception:
                state = "unavailable"
            raise ReplaceApplicationError(
                "The replacement did not complete cleanly; inspect its transaction journal and use explicit recovery.",
                transaction_id=transaction.transaction_id,
                journal_state=state,
            ) from exc

        try:
            final_record = self._journal.get(transaction.transaction_id)
        except Exception as exc:
            raise ReplaceApplicationError(
                "The adapter returned, but the final replacement journal state could not be verified.",
                transaction_id=transaction.transaction_id,
                journal_state="unavailable",
            ) from exc
        if (
            final_record.state is not ReplaceState.PUBLISHED
            or final_record.original_identity != original_identity
            or final_record.backup_identity != original_identity
            or final_record.stage_identity != result.identity
            or result.backup_identity != original_identity
            or result.sha256 != content_digest
            or result.size_bytes != len(content)
        ):
            raise ReplaceApplicationError(
                "The adapter result does not match the durable PUBLISHED target/backup identity binding.",
                transaction_id=transaction.transaction_id,
                journal_state=final_record.state.value,
            )

        return ReplaceCommitResponse(
            transaction_id=transaction.transaction_id,
            approval_request_id=request_id,
            workspace=registered.name,
            relative_path=prepared.relative_path,
            backup_relative_path=f"{prepared.relative_path.rsplit('/', 1)[0] + '/' if '/' in prepared.relative_path else ''}{backup_name}",
            size_bytes=result.size_bytes,
            sha256=result.sha256,
            original_sha256=old_hash,
        )

    def _purge_expired_locked(self) -> None:
        now = self._clock()
        expired = [key for key, entry in self._approved.items() if now >= entry.expires_at]
        for request_id in expired:
            entry = self._approved.pop(request_id)
            self._invalidate_entry(request_id, entry, "resource_changed")

    def _invalidate_record(self, record: ApprovalRecord, reason: str) -> None:
        try:
            self._approval_store.invalidate_approved(
                record.request_id,
                client_id=record.client_id,
                session_id=record.session_id,
                workspace=record.workspace,
                reason=reason,
            )
        except Exception:
            pass

    def _invalidate_entry(self, request_id: str, entry: _ApprovedPreview, reason: str) -> None:
        try:
            self._approval_store.invalidate_approved(
                request_id,
                client_id=entry.client_id,
                session_id=entry.session_id,
                workspace=entry.workspace,
                reason=reason,
            )
        except Exception:
            pass

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            pending = tuple(self._approved.items())
            self._approved.clear()
        for request_id, entry in pending:
            self._invalidate_entry(request_id, entry, "resource_changed")

    def _require_open(self) -> None:
        if self._closed:
            raise DomainError(ErrorCode.PERMISSION_DENIED, "Replace application service is closed.")
