"""Adapter from the persistent client registry to the authorization policy."""

from __future__ import annotations

from devbridge.authorization import WorkspaceGrant, WorkspaceOperation
from devbridge.client_registry import ClientRegistryStore


class RegistryWorkspaceGrantProvider:
    """Load one active client's current workspace grants from the registry.

    The provider deliberately does not cache. WorkspacePolicy owns the
    per-request snapshot/version behavior and fails closed if this lookup fails.
    """

    def __init__(self, registry: ClientRegistryStore) -> None:
        if not isinstance(registry, ClientRegistryStore):
            raise TypeError("registry must be a ClientRegistryStore.")
        self._registry = registry

    def __call__(self, client_id: str) -> tuple[WorkspaceGrant, ...]:
        records = self._registry.get_workspace_grants(client_id)
        try:
            return tuple(
                WorkspaceGrant(
                    principal_id=client_id,
                    workspace=record.workspace,
                    operations=frozenset(
                        WorkspaceOperation(operation) for operation in record.operations
                    ),
                )
                for record in records
            )
        except (TypeError, ValueError) as exc:
            # Corrupt or unsupported persisted data must never become a partial grant.
            raise RuntimeError("Client workspace grant data is invalid.") from exc
