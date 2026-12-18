"""Internal application orchestration for approved create-only file operations.

This service is not registered as an MCP tool. Prepared previews remain in
server memory, bound to the exact local request context, until a one-time
approved request is committed or expires.
"""
from __future__ import annotations

import hashlib
import secrets
import threading
import time
from dataclasses import dataclass

from devbridge.approval_service import ApprovalContext, ApprovalService
from devbridge.approvals import ApprovalRecord, ApprovalState
from devbridge.authorization import WorkspaceOperation, WorkspacePolicy
from devbridge.commit_validation import CommitValidationService
from devbridge.create_journal import CreateTransactionJournal, CreateTransactionState
from devbridge.windows_native_api import WindowsFileIdentity
from devbridge.errors import DomainError, ErrorCode
from devbridge.file_preview import FilePreviewService, PreparedFileOperation
from devbridge.identity import LocalIdentityProvider, RequestContext
from devbridge.workspaces import WorkspaceRegistry
from devbridge.windows_journalled_create import WindowsJournalledCreateAdapter


MAX_APPROVED_PREVIEWS = 128
STAGE_PREFIX = ".__devbridge_stage__"


class CreateApplicationError(RuntimeError):
    """A consumed approval could not complete its journalled create transaction."""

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
class CreateApprovalResponse:
    request_id: str
    state: ApprovalState
    target: str
    effect: str
    preview: str
    impact: str
    expires_at: float


@dataclass(frozen=True, slots=True)
class CreateCommitResponse:
    transaction_id: str
    approval_request_id: str
    workspace: str
    relative_path: str
    size_bytes: int
    sha256: str


@dataclass(frozen=True, slots=True)
class _ApprovedPreview:
    prepared: PreparedFileOperation
    client_id: str
    session_id: str
    workspace: str
    expires_at: float


class CreateApplicationService:
    """Coordinate preview -> trusted approval -> revalidation -> journalled create."""

    def __init__(
        self,
        *,
        identity_provider: LocalIdentityProvider,
        policy: WorkspacePolicy,
        registry: WorkspaceRegistry,
        previews: FilePreviewService,
        approval_service: ApprovalService,
        commit_validation: CommitValidationService,
        journal: CreateTransactionJournal,
        adapter: WindowsJournalledCreateAdapter,
        clock=time.time,
    ) -> None:
        self._identity = identity_provider
        self._policy = policy
        self._registry = registry
        self._previews = previews
        self._approval_service = approval_service
        self._commit_validation = commit_validation
        self._journal = journal
        self._adapter = adapter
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
    ) -> CreateApprovalResponse:
        """Prepare one exact create preview and synchronously request trusted approval."""
        self._require_open()
        self._identity.require_active(request_context)
        registered = self._registry.get(workspace)
        self._policy.authorize(
            request_context,
            registered.name,
            WorkspaceOperation.FILE_CREATE,
        )
        prepared = self._previews.prepare_create(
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
            now = self._clock()
            expired_ids = [
                request_id
                for request_id, entry in self._approved.items()
                if now >= entry.expires_at
            ]
            for expired_id in expired_ids:
                del self._approved[expired_id]
            if len(self._approved) + self._approval_slots_in_flight >= MAX_APPROVED_PREVIEWS:
                raise DomainError(
                    ErrorCode.RESOURCE_LIMIT,
                    "Too many approved create previews are awaiting commit.",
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
                or record.operation != "file.create"
            ):
                raise CreateApplicationError("Approval result does not match the server-owned create request.")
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
            if self._closed:
                raise DomainError(ErrorCode.PERMISSION_DENIED, "Create application service closed during approval.")
        return CreateApprovalResponse(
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
    ) -> CreateCommitResponse:
        """Commit under an identity lease and the exact current workspace grant."""
        self._identity.require_active(request_context)
        if not isinstance(request_id, str) or not request_id or len(request_id) > 128:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "A valid create approval request ID is required.")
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
            operation=WorkspaceOperation.FILE_CREATE,
        )

    def _commit_approved_under_identity_lease(
        self,
        *,
        request_context: RequestContext,
        request_id: str,
    ) -> CreateCommitResponse:
        """Consume one server-held approved preview and execute its journalled create."""
        self._require_open()
        self._identity.require_active(request_context)
        if not isinstance(request_id, str) or not request_id or len(request_id) > 128:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "A valid approval request ID is required.")

        with self._lock:
            entry = self._approved.get(request_id)
            if entry is None:
                raise DomainError(
                    ErrorCode.APPROVAL_INVALID,
                    "No approved create preview is available for this request.",
                )
            if (
                entry.client_id != request_context.principal_id
                or entry.session_id != request_context.session_id
            ):
                raise DomainError(
                    ErrorCode.APPROVAL_INVALID,
                    "The approved create preview belongs to a different requester context.",
                )
            if self._clock() >= entry.expires_at:
                del self._approved[request_id]
                raise DomainError(ErrorCode.APPROVAL_INVALID, "The approved create preview has expired.")
            # Remove before validation/commit: this in-memory capability is one-use.
            del self._approved[request_id]

        prepared = entry.prepared
        authorization = self._commit_validation.consume_approved_prepared(
            request_context=request_context,
            prepared=prepared,
            request_id=request_id,
        )
        if authorization.record.state is not ApprovalState.CONSUMED:
            raise DomainError(ErrorCode.APPROVAL_INVALID, "The create approval was not consumed.")

        arguments = prepared.approval_arguments()
        if set(arguments) != {"path", "content", "expected_parent_handle_identities"}:
            raise CreateApplicationError("Prepared create arguments do not match the expected schema.")
        if arguments["path"] != prepared.relative_path:
            raise CreateApplicationError("Prepared create path does not match its immutable preview.")
        content_text = arguments["content"]
        parent_identities = arguments["expected_parent_handle_identities"]
        if (
            not isinstance(content_text, str)
            or not isinstance(parent_identities, list)
            or tuple(parent_identities) != prepared.parent_handle_identities
        ):
            raise CreateApplicationError("Prepared create content or parent identity binding is invalid.")
        content = content_text.encode("utf-8")
        content_digest = hashlib.sha256(content).hexdigest()

        registered = self._registry.get(prepared.workspace)
        stage_name = STAGE_PREFIX + secrets.token_hex(16)
        try:
            transaction = self._journal.create(
                workspace=registered.name,
                relative_path=prepared.relative_path,
                stage_name=stage_name,
                parent_identity_chain=prepared.parent_handle_identities,
                expected_sha256=content_digest,
                expected_size_bytes=len(content),
            )
        except Exception as exc:
            raise CreateApplicationError(
                "Approval was consumed, but the create transaction could not be journalled; no file operation was started."
            ) from exc

        try:
            result = self._adapter.create(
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
            raise CreateApplicationError(
                "The create operation did not complete cleanly; inspect its journal state before retrying.",
                transaction_id=transaction.transaction_id,
                journal_state=state,
            ) from exc

        try:
            final_record = self._journal.get(transaction.transaction_id)
        except Exception as exc:
            raise CreateApplicationError(
                "The adapter returned, but the final journal state could not be verified.",
                transaction_id=transaction.transaction_id,
                journal_state="unavailable",
            ) from exc
        if (
            final_record.state is not CreateTransactionState.PUBLISHED
            or final_record.expected_sha256 != content_digest
            or final_record.expected_size_bytes != len(content)
            or final_record.stage_identity is None
            or not isinstance(result.identity, WindowsFileIdentity)
            or result.identity.volume_serial != final_record.stage_identity.volume_serial
            or result.identity.file_id.hex() != final_record.stage_identity.file_id_hex
            or result.sha256 != content_digest
            or result.size_bytes != len(content)
        ):
            raise CreateApplicationError(
                "The adapter result does not match the durable PUBLISHED journal identity/content binding.",
                transaction_id=transaction.transaction_id,
                journal_state=final_record.state.value,
            )

        return CreateCommitResponse(
            transaction_id=transaction.transaction_id,
            approval_request_id=request_id,
            workspace=registered.name,
            relative_path=prepared.relative_path,
            size_bytes=result.size_bytes,
            sha256=result.sha256,
        )

    def close(self) -> None:
        """Drop all in-memory approved preview capabilities on server shutdown."""
        with self._lock:
            self._closed = True
            self._approved.clear()

    def _require_open(self) -> None:
        if self._closed:
            raise DomainError(ErrorCode.PERMISSION_DENIED, "Create application service is closed.")
