"""Operation-scoped, default-deny authorization for registered workspaces."""
from __future__ import annotations

import hashlib
import json
import logging
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum

from devbridge.errors import DomainError, ErrorCode
from devbridge.identity import (
    LocalIdentityProvider,
    RequestContext,
    RequestIdentityProvider,
    TransportKind,
)

logger = logging.getLogger(__name__)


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
                or not isinstance(grant.operations, (set, frozenset))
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
        self._dynamic_grant_snapshots: dict[
            str, tuple[tuple[tuple[str, tuple[str, ...]], ...] | None, int]
        ] = {}
        self._version_lock = threading.RLock()
        self._dynamic_lookup_generation: dict[str, int] = {}

    @staticmethod
    def _hash_policy(
        grants: dict[tuple[str, str], frozenset[WorkspaceOperation]],
        listing: frozenset[str],
        dynamic: dict[str, tuple[tuple[tuple[str, tuple[str, ...]], ...] | None, int]] | None = None,
    ) -> str:
        canonical = {
            "grants": [
                {
                    "principal_id": principal,
                    "workspace": workspace,
                    "operations": sorted(op.value for op in operations),
                }
                for (principal, workspace), operations in sorted(grants.items())
            ],
            "workspace_list_principals": sorted(listing),
            "dynamic_client_grants": {
                client_id: {
                    "revision": revision,
                    "snapshot": (
                        None
                        if snapshot is None
                        else [
                            {"workspace": workspace, "operations": list(operations)}
                            for workspace, operations in snapshot
                        ]
                    ),
                }
                for client_id, (snapshot, revision) in sorted((dynamic or {}).items())
            },
        }
        encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(encoded.encode("ascii")).hexdigest()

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
        """Hash static policy only; use policy_version_for for request approvals."""
        with self._version_lock:
            return self._hash_policy(self._grants, self._workspace_list_principals)

    def policy_version_for(self, context: RequestContext) -> str:
        """Return a policy version scoped to the requesting authenticated client.

        A client's first lookup or grant update must not invalidate another
        client's pending approval. Static server policy remains part of every
        client's version.
        """
        with self._version_lock:
            dynamic = {}
            if context.transport is TransportKind.AUTHENTICATED_CLIENT:
                snapshot = self._dynamic_grant_snapshots.get(context.principal_id)
                if snapshot is not None:
                    dynamic[context.principal_id] = snapshot
            return self._hash_policy(
                self._grants,
                self._workspace_list_principals,
                dynamic,
            )

    def _current_client_grants(self, client_id: str) -> tuple[WorkspaceGrant, ...]:
        if self._dynamic_client_grants is None:
            return ()
        with self._version_lock:
            lookup_generation = self._dynamic_lookup_generation.get(client_id, 0) + 1
            self._dynamic_lookup_generation[client_id] = lookup_generation
        try:
            supplied = self._dynamic_client_grants(client_id)
            grants = tuple(supplied)
            normalized: list[WorkspaceGrant] = []
            for grant in grants:
                if (
                    not isinstance(grant, WorkspaceGrant)
                    or grant.principal_id != client_id
                    or not isinstance(grant.workspace, str)
                    or not grant.workspace.strip()
                    or not isinstance(grant.operations, (set, frozenset))
                    or not grant.operations
                    or any(not isinstance(operation, WorkspaceOperation) for operation in grant.operations)
                ):
                    raise ValueError("Dynamic client grant record is malformed.")
                normalized.append(
                    WorkspaceGrant(client_id, grant.workspace, frozenset(grant.operations))
                )
        except Exception:
            logger.exception("Dynamic workspace grant lookup or validation failed for client %s.", client_id)
            if not self._record_dynamic_snapshot(client_id, None, lookup_generation):
                return ()
            return ()

        snapshot = tuple(sorted(
            (grant.workspace, tuple(sorted(operation.value for operation in grant.operations)))
            for grant in normalized
        ))
        if not self._record_dynamic_snapshot(client_id, snapshot, lookup_generation):
            # A newer lookup completed first. Never authorize from this stale result.
            return ()
        return tuple(normalized)

    def _record_dynamic_snapshot(
        self,
        client_id: str,
        snapshot: tuple[tuple[str, tuple[str, ...]], ...] | None,
        lookup_generation: int,
    ) -> bool:
        """Record each distinct observed state with a monotonic per-client revision.

        The revision prevents an A -> unavailable -> A (or A -> B -> A)
        transition from resurrecting approvals bound to the original A state.
        """
        with self._version_lock:
            if self._dynamic_lookup_generation.get(client_id) != lookup_generation:
                return False
            previous = self._dynamic_grant_snapshots.get(client_id)
            if previous is None:
                revision = 1
            elif previous[0] == snapshot:
                return True
            else:
                revision = previous[1] + 1
            self._dynamic_grant_snapshots[client_id] = (snapshot, revision)
            return True

    def authorize_workspace_listing(self, context: RequestContext) -> None:
        self._identity_provider.require_active(context)
        if context.transport is TransportKind.AUTHENTICATED_CLIENT:
            dynamic = self._current_client_grants(context.principal_id)
            static_listing = any(
                WorkspaceOperation.WORKSPACE_LIST in operations
                for (principal, _workspace), operations in self._grants.items()
                if principal == context.principal_id
            )
            if (
                context.principal_id not in self._workspace_list_principals
                or not static_listing
                and not any(
                    WorkspaceOperation.WORKSPACE_LIST in grant.operations
                    for grant in dynamic
                )
            ):
                raise DomainError(
                    ErrorCode.PERMISSION_DENIED,
                    "The authenticated client is not allowed to list workspaces.",
                )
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

        allowed = self._grants.get((context.principal_id, workspace), frozenset())
        if context.transport is TransportKind.AUTHENTICATED_CLIENT:
            dynamic = self._current_client_grants(context.principal_id)
            dynamic_allowed = frozenset(
                granted_operation
                for grant in dynamic
                if grant.workspace == workspace
                for granted_operation in grant.operations
            )
            allowed = allowed | dynamic_allowed
        if operation not in allowed:
            raise DomainError(
                ErrorCode.PERMISSION_DENIED,
                "The requested operation is not granted for this workspace.",
            )
