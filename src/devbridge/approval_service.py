"""Internal application service coordinating approval persistence and trusted UI.

This module is deliberately not imported by the MCP server. ApprovalContext must be
constructed from server-owned identity, never from model arguments.
"""

from __future__ import annotations

from dataclasses import dataclass

from devbridge.approvals import ApprovalRecord, ApprovalState, ApprovalStore
from devbridge.file_preview import PreparedFileOperation
from devbridge.identity import LocalIdentityProvider, RequestContext
from devbridge.windows_approval_ipc import ApprovalPresentation, request_trusted_approval


@dataclass(frozen=True, slots=True)
class ApprovalContext:
    """Server-resolved requester identity and workspace authorization context."""

    client_id: str
    session_id: str
    workspace: str

    def __post_init__(self) -> None:
        for name, value in (
            ("client_id", self.client_id),
            ("session_id", self.session_id),
            ("workspace", self.workspace),
        ):
            if (
                not isinstance(value, str)
                or not value
                or len(value) > 256
                or any(ord(char) < 0x20 for char in value)
            ):
                raise ValueError(f"Approval context {name} is invalid.")

    @classmethod
    def from_local_request(
        cls,
        identity_provider: LocalIdentityProvider,
        request_context: RequestContext,
        workspace: str,
    ) -> ApprovalContext:
        """Resolve approval identity only from the active server-owned STDIO context."""
        identity_provider.require_active(request_context)
        return cls(
            client_id=request_context.principal_id,
            session_id=request_context.session_id,
            workspace=workspace,
        )


class ApprovalServiceError(RuntimeError):
    """The approval adapter returned a result outside the expected request boundary."""


class ApprovalService:
    """Create a bound pending record and obtain a trusted local decision.

    This internal service does not perform mutations. The caller must authorize the
    workspace before requesting approval and must revalidate policy/resource state
    again immediately before any future commit operation.
    """

    def __init__(self, store: ApprovalStore) -> None:
        self._store = store

    def request_prepared(
        self,
        *,
        context: ApprovalContext,
        prepared: PreparedFileOperation,
        ttl_seconds: int = 120,
    ) -> ApprovalRecord:
        """Bind only server-generated preview material to the persisted approval."""
        if not isinstance(context, ApprovalContext):
            raise TypeError("context must be a server-created ApprovalContext.")
        if not isinstance(prepared, PreparedFileOperation):
            raise TypeError("prepared must be a server-generated PreparedFileOperation.")
        if prepared.workspace != context.workspace:
            raise ApprovalServiceError("Prepared operation workspace does not match the trusted context.")
        presentation = ApprovalPresentation(
            target=prepared.presentation_target,
            effect=prepared.presentation_effect,
            preview=prepared.presentation_preview,
            impact=prepared.presentation_impact,
        )
        return self.request(
            context=context,
            operation=prepared.operation,
            arguments=prepared.approval_arguments(),
            resource_fingerprint=prepared.resource_fingerprint,
            presentation=presentation,
            ttl_seconds=ttl_seconds,
        )

    def request(
        self,
        *,
        context: ApprovalContext,
        operation: str,
        arguments: dict[str, object],
        resource_fingerprint: str,
        presentation: ApprovalPresentation,
        ttl_seconds: int = 120,
    ) -> ApprovalRecord:
        """Persist one exact request, then obtain an authenticated UI decision."""
        if not isinstance(context, ApprovalContext):
            raise TypeError("context must be a server-created ApprovalContext.")
        if not isinstance(presentation, ApprovalPresentation):
            raise TypeError("presentation must be a trusted ApprovalPresentation.")

        record = self._store.create_request(
            client_id=context.client_id,
            session_id=context.session_id,
            workspace=context.workspace,
            operation=operation,
            arguments=arguments,
            resource_fingerprint=resource_fingerprint,
            ttl_seconds=ttl_seconds,
        )
        try:
            result = request_trusted_approval(self._store, record, presentation)
            if not isinstance(result, ApprovalRecord) or result.request_id != record.request_id:
                raise ApprovalServiceError("The approval adapter returned a different request.")
            binding = (
                "client_id", "session_id", "workspace", "operation", "arguments",
                "resource_fingerprint", "created_at", "expires_at",
            )
            if any(getattr(result, field) != getattr(record, field) for field in binding):
                raise ApprovalServiceError("The approval adapter changed the persisted request binding.")
            if result.state not in (
                ApprovalState.APPROVED,
                ApprovalState.REJECTED,
                ApprovalState.EXPIRED,
                ApprovalState.INVALIDATED,
            ):
                raise ApprovalServiceError("The approval adapter returned a non-terminal state.")
            return result
        except Exception:
            # An adapter failure must never leave a request in an approvable state.
            try:
                current = self._store.get_request(record.request_id)
                if current.state is ApprovalState.PENDING:
                    self._store.decide(record.request_id, approved=False)
            except Exception:
                # If persistence is unavailable, no caller receives an approval result.
                pass
            raise
