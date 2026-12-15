"""Internal application service coordinating approval persistence and trusted UI.

This module is deliberately not imported by the MCP server. ApprovalContext must be
constructed by a future server-managed identity provider, never from model arguments.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from devbridge.approvals import ApprovalRecord, ApprovalState, ApprovalStore
from devbridge.windows_approval_ipc import (
    ApprovalPresentation,
    request_trusted_approval,
)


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


DecisionAdapter = Callable[
    [ApprovalStore, ApprovalRecord, ApprovalPresentation],
    ApprovalRecord,
]


class ApprovalService:
    """Create a bound pending record and obtain a trusted local decision.

    This is an internal service seam only. It does not authenticate the context itself,
    compute resource fingerprints, generate previews, or authorize/perform mutations.
    Those responsibilities belong to future application services and adapters.
    """

    def __init__(
        self,
        store: ApprovalStore,
        *,
        decision_adapter: DecisionAdapter = request_trusted_approval,
    ) -> None:
        self._store = store
        self._decision_adapter = decision_adapter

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
            return self._decision_adapter(self._store, record, presentation)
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
