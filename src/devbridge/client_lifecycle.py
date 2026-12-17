"""Coordinate client credential revocation with session and approval invalidation.

The registry is authoritative for authorization. Cleanup in the approval database is
transactional and best-effort: if it is unavailable, revoked credentials still fail
the registry-backed commit lease, and the caller receives an explicit warning.
"""
from __future__ import annotations

from dataclasses import dataclass

from devbridge.approvals import ApprovalStore, ApprovalStoreError
from devbridge.client_registry import ClientCredentialRecord, ClientRegistryStore
from devbridge.client_sessions import ClientSessionProvider


@dataclass(frozen=True, slots=True)
class ClientLifecycleOutcome:
    """Observable cleanup result after a committed credential lifecycle change."""

    approvals_invalidated: int
    sessions_invalidated: int
    approval_cleanup_complete: bool


class ClientLifecycleService:
    """Apply registry revocation first, then invalidate related in-memory/persisted state.

    The registry remains the authorization source of truth. Every request and commit
    must revalidate against it; session eviction and approval-state cleanup are
    additional hygiene and usability controls, not substitutes for that check.
    """

    def __init__(
        self,
        registry: ClientRegistryStore,
        approvals: ApprovalStore,
        sessions: ClientSessionProvider | None = None,
    ) -> None:
        if not isinstance(registry, ClientRegistryStore):
            raise TypeError("registry must be a ClientRegistryStore.")
        if not isinstance(approvals, ApprovalStore):
            raise TypeError("approvals must be an ApprovalStore.")
        if sessions is not None and not isinstance(sessions, ClientSessionProvider):
            raise TypeError("sessions must be a ClientSessionProvider or None.")
        self._registry = registry
        self._approvals = approvals
        self._sessions = sessions

    def _invalidate_related_state(
        self,
        client_id: str,
        *,
        reason: str,
    ) -> ClientLifecycleOutcome:
        sessions_invalidated = (
            self._sessions.invalidate_client_sessions(client_id)
            if self._sessions is not None
            else 0
        )
        try:
            approvals_invalidated = self._approvals.invalidate_client_approvals(
                client_id,
                reason=reason,
            )
        except ApprovalStoreError:
            # The credential is already revoked in the authoritative registry.
            # Commit-time identity leases still deny all operations using it.
            return ClientLifecycleOutcome(
                approvals_invalidated=0,
                sessions_invalidated=sessions_invalidated,
                approval_cleanup_complete=False,
            )
        return ClientLifecycleOutcome(
            approvals_invalidated=approvals_invalidated,
            sessions_invalidated=sessions_invalidated,
            approval_cleanup_complete=True,
        )

    def rotate_credential(
        self,
        *,
        client_id: str,
        credential_id: str,
        secret_digest: str,
        expires_at: float | None = None,
    ) -> tuple[ClientCredentialRecord, ClientLifecycleOutcome]:
        credential = self._registry.rotate_credential(
            client_id=client_id,
            credential_id=credential_id,
            secret_digest=secret_digest,
            expires_at=expires_at,
        )
        outcome = self._invalidate_related_state(
            client_id,
            reason="credential_rotated",
        )
        return credential, outcome

    def revoke_credential(self, credential_id: str) -> ClientLifecycleOutcome:
        credential = self._registry.get_credential(credential_id)
        self._registry.revoke_credential(credential_id)
        return self._invalidate_related_state(
            credential.client_id,
            reason="credential_revoked",
        )

    def disable_client(self, client_id: str) -> ClientLifecycleOutcome:
        self._registry.disable_client(client_id)
        return self._invalidate_related_state(
            client_id,
            reason="client_disabled",
        )
