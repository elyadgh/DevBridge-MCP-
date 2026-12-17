"""Operation-scoped, default-deny authorization for registered workspaces."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import StrEnum
from collections.abc import Callable
from typing import Iterable

from devbridge.errors import DomainError, ErrorCode
from devbridge.identity import (
    LocalIdentityProvider,
    RequestContext,
    RequestIdentityProvider,
    TransportKind,
)


class WorkspaceOperation(StrEnum):
    """Closed set of workspace operations understood by the policy engine."""

    WORKSPACE_LIST = "workspace.list"
    DIRECTORY_LIST = "directory.list"
    FILE_READ = "file.read"
    FILE_CREATE = "file.create"
    FILE_REPLACE = "file.replace"
    FILE_RECOVER = "file.recover"
    FILE_MOVE = "file.move"
    FILE_DELETE = "file.delete"
    PROCESS_EXECUTE = "process.execute"


@dataclass(frozen=True, slots=True)
class WorkspaceGrant:
    """Explicit allow-list for one principal and one workspace."""

    principal_id: str
    workspace: str
    operations: frozenset[WorkspaceOperation]


class WorkspacePolicy:
    """Evaluate server-owned grants; absence of a grant always means deny."""

    def __init__(
        self,
        identity_provider: RequestIdentityProvider,
        grants: Iterable[WorkspaceGrant],
        *,
        workspace_list_principals: Iterable[str] = (),
        dynamic_client_grants: Callable[[str], Iterable[WorkspaceGrant]] | None = None,
    ) -> None:
        self._identity_provider = identity_provider
        normalized: dict[tuple[str, str], frozenset[WorkspaceOperation]] = {}
        for grant in grants:
            if not isinstance(grant, WorkspaceGrant):
                raise TypeError("grants must contain WorkspaceGrant values.")
            if (
                not isinstance(grant.principal_id, str)
                or not grant.principal_id.strip()
                or not isinstance(grant.workspace, str)
                or not grant.workspace.strip()
                or not grant.operations
                or any(not isinstance(op, WorkspaceOperation) for op in grant.operations)
            ):
                raise ValueError("Workspace grant is invalid.")
            key = (grant.principal_id, grant.workspace)
            if key in normalized:
                raise ValueError("Duplicate principal/workspace grants are not allowed.")
            normalized[key] = frozenset(grant.operations)

        listing = frozenset(workspace_list_principals)
        if any(not isinstance(item, str) or not item.strip() for item in listing):
            raise ValueError("Workspace-list principals must be non-empty strings.")

        if dynamic_client_grants is not None and not callable(dynamic_client_grants):
            raise TypeError("dynamic_client_grants must be callable or None.")
        self._grants = normalized
        self._workspace_list_principals = listing
        self._dynamic_client_grants = dynamic_client_grants
        canonical = {
            "grants": [
                {
                    "principal_id": principal,
                    "workspace": workspace,
                    "operations": sorted(op.value for op in operations),
                }
                for (principal, workspace), operations in sorted(normalized.items())
            ],
            "workspace_list_principals": sorted(listing),
        }
        encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        self._policy_version = hashlib.sha256(encoded.encode("ascii")).hexdigest()

    @classmethod
    def read_only(
        cls,
        identity_provider: LocalIdentityProvider,
        workspace_names: Iterable[str],
    ) -> WorkspacePolicy:
        """Create explicit list/read grants for each enabled registered workspace."""
        principal = identity_provider.context.principal_id
        grants = tuple(
            WorkspaceGrant(
                principal_id=principal,
                workspace=name,
                operations=frozenset(
                    {WorkspaceOperation.DIRECTORY_LIST, WorkspaceOperation.FILE_READ}
                ),
            )
            for name in workspace_names
        )
        return cls(
            identity_provider,
            grants,
            workspace_list_principals=(principal,),
        )

    @property
    def policy_version(self) -> str:
        """Stable hash of normalized, non-secret authorization policy data."""
        return self._policy_version

    def _current_client_grants(self, client_id: str) -> tuple[WorkspaceGrant, ...]:
        if self._dynamic_client_grants is None:
            return ()
        try:
            grants = tuple(self._dynamic_client_grants(client_id))
        except Exception:
            return ()
        if any(
            not isinstance(grant, WorkspaceGrant)
            or grant.principal_id != client_id
            or not isinstance(grant.workspace, str)
            or not grant.workspace
            or not grant.operations
            or any(not isinstance(operation, WorkspaceOperation) for operation in grant.operations)
            for grant in grants
        ):
            return ()
        return grants

    def authorize_workspace_listing(self, context: RequestContext) -> None:
        self._identity_provider.require_active(context)
        if context.transport is TransportKind.AUTHENTICATED_CLIENT:
            if not self._current_client_grants(context.principal_id):
                raise DomainError(ErrorCode.PERMISSION_DENIED, "The authenticated client is not allowed to list workspaces.")
            return
        if context.principal_id not in self._workspace_list_principals:
            raise DomainError(
                ErrorCode.PERMISSION_DENIED,
                "The local principal is not allowed to list workspaces.",
            )

    def authorize(
        self,
        context: RequestContext,
        workspace: str,
        operation: WorkspaceOperation,
    ) -> None:
        """Authorize one known operation on one exact workspace."""
        self._identity_provider.require_active(context)
        if not isinstance(workspace, str) or not workspace:
            raise DomainError(ErrorCode.PERMISSION_DENIED, "Workspace access is denied.")
        if not isinstance(operation, WorkspaceOperation):
            raise DomainError(ErrorCode.PERMISSION_DENIED, "Unknown workspace operation is denied.")

        if context.transport is TransportKind.AUTHENTICATED_CLIENT:
            allowed = frozenset(
                operation
                for grant in self._current_client_grants(context.principal_id)
                if grant.workspace == workspace
                for operation in grant.operations
            )
        else:
            allowed = self._grants.get((context.principal_id, workspace), frozenset())
        if operation not in allowed:
            raise DomainError(
                ErrorCode.PERMISSION_DENIED,
                "The requested operation is not granted for this workspace.",
            )
