"""Pre-commit authorization and approval revalidation.

This service consumes an approved request only after rechecking server identity,
workspace authorization, policy version, and the current resource fingerprint.
It does not perform filesystem mutations and does not eliminate the race window
between validation and a future handle-relative filesystem commit.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from devbridge.approvals import ApprovalConflict, ApprovalRecord, ApprovalState, ApprovalStore
from devbridge.client_authentication import ClientAuthenticationError
from devbridge.client_authentication import ClientAuthenticationError
from devbridge.authorization import WorkspaceOperation, WorkspacePolicy
from devbridge.errors import DomainError, ErrorCode
from devbridge.file_preview import PreparedFileOperation
from devbridge.identity import RequestContext, RequestIdentityProvider
from devbridge.resource_fingerprint import ResourceFingerprintService
from devbridge.workspaces import WorkspaceRegistry


@dataclass(frozen=True, slots=True)
class CommitAuthorization:
    """Consumed, exact approval binding ready for a future filesystem adapter."""

    record: ApprovalRecord
    prepared: PreparedFileOperation


class CommitValidationService:
    """Revalidate all mutable authorization/resource state immediately before commit."""

    _OPERATIONS = {
        "file.create": WorkspaceOperation.FILE_CREATE,
        "file.replace": WorkspaceOperation.FILE_REPLACE,
    }

    def __init__(
        self,
        *,
        identity_provider: RequestIdentityProvider,
        policy: WorkspacePolicy,
        registry: WorkspaceRegistry,
        fingerprints: ResourceFingerprintService,
        approvals: ApprovalStore,
    ) -> None:
        self._identity = identity_provider
        self._policy = policy
        self._registry = registry
        self._fingerprints = fingerprints
        self._approvals = approvals

    def run_with_identity_lease(
        self,
        request_context: RequestContext,
        action: Callable[[], object],
    ) -> object:
        """Serialize a complete approved commit against identity/session revocation.

        The callback must be bounded and must not write to the client registry.
        It includes approval consumption and the protected side effect so revocation
        cannot interleave after authorization but before publication.
        """
        if not callable(action):
            raise TypeError("action must be callable.")
        try:
            return self._identity.run_if_active(request_context, action)
        except ClientAuthenticationError:
            raise DomainError(
                ErrorCode.PERMISSION_DENIED,
                "The authenticated client session is invalid.",
            ) from None

    def _invalidate(
        self,
        *,
        request_id: str,
        request_context: RequestContext,
        workspace: str,
        reason: str,
    ) -> None:
        try:
            self._approvals.invalidate_approved(
                request_id,
                client_id=request_context.principal_id,
                session_id=request_context.session_id,
                workspace=workspace,
                reason=reason,
            )
        except ApprovalConflict:
            # A missing, foreign, expired, or already-consumed request remains unusable.
            pass
        raise DomainError(
            ErrorCode.APPROVAL_INVALID,
            "Approval is no longer valid; prepare a new preview and request approval again.",
        )

    def consume_approved_prepared(
        self,
        *,
        request_context: RequestContext,
        prepared: PreparedFileOperation,
        request_id: str,
    ) -> CommitAuthorization:
        """Revalidate and atomically consume an approval; never writes to the filesystem."""
        self._identity.require_active(request_context)
        if not isinstance(prepared, PreparedFileOperation):
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "A server-generated prepared operation is required.")
        if not prepared.workspace:
            raise DomainError(ErrorCode.INVALID_ARGUMENT, "Prepared workspace is invalid.")

        operation = self._OPERATIONS.get(prepared.operation)
        if operation is None:
            self._invalidate(
                request_id=request_id,
                request_context=request_context,
                workspace=prepared.workspace,
                reason="operation_mismatch",
            )

        try:
            registered = self._registry.get(prepared.workspace)
            self._policy.authorize(request_context, registered.name, operation)
        except DomainError:
            self._invalidate(
                request_id=request_id,
                request_context=request_context,
                workspace=prepared.workspace,
                reason="authorization_denied",
            )

        if prepared.policy_version != self._policy.policy_version:
            self._invalidate(
                request_id=request_id,
                request_context=request_context,
                workspace=prepared.workspace,
                reason="policy_changed",
            )

        try:
            current = self._fingerprints.inspect_file(
                registered.name,
                prepared.relative_path,
                policy_version=self._policy.policy_version,
                allow_missing=(operation is WorkspaceOperation.FILE_CREATE),
            )
        except DomainError:
            self._invalidate(
                request_id=request_id,
                request_context=request_context,
                workspace=prepared.workspace,
                reason="resource_changed",
            )

        if current.fingerprint != prepared.resource_fingerprint:
            self._invalidate(
                request_id=request_id,
                request_context=request_context,
                workspace=prepared.workspace,
                reason="resource_changed",
            )

        try:
            consumed = self._approvals.consume(
                request_id,
                client_id=request_context.principal_id,
                session_id=request_context.session_id,
                workspace=registered.name,
                operation=prepared.operation,
                arguments=prepared.approval_arguments(),
                resource_fingerprint=current.fingerprint,
            )
        except ApprovalConflict as exc:
            raise DomainError(
                ErrorCode.APPROVAL_INVALID,
                "Approval is missing, expired, already used, or does not match this operation.",
            ) from exc

        if consumed.state is not ApprovalState.CONSUMED:
            raise DomainError(ErrorCode.APPROVAL_INVALID, "Approval was not consumed.")
        return CommitAuthorization(record=consumed, prepared=prepared)
