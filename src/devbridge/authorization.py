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


def _normalize_grant(
    grant: WorkspaceGrant,
    *,
    expected_principal_id: str | None = None,
) -> WorkspaceGrant:
    """Validate and freeze one grant record using shared rules."""
    if not isinstance(grant, WorkspaceGrant):
        raise TypeError("grants must contain WorkspaceGrant values.")
    if (
        not isinstance(grant.principal_id, str)
        or not grant.principal_id.strip()
        or expected_principal_id is not None
        and grant.principal_id != expected_principal_id
        or not isinstance(grant.workspace, str)
        or not grant.workspace.strip()
        or not isinstance(grant.operations, (set, frozenset))
        or not grant.operations
        or any(not isinstance(operation, WorkspaceOperation) for operation in grant.operations)
    ):
        raise ValueError("Workspace grant is invalid.")
    return WorkspaceGrant(
        grant.principal_id,
        grant.workspace,
        frozenset(grant.operations),
    )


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
            validated = _normalize_grant(grant)
            key = (validated.principal_id, validated.workspace)
            if key in normalized:
                raise ValueError("Duplicate principal/workspace grants are not allowed.")
            normalized[key] = validated.operations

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
        self._version_condition = threading.Condition(self._version_lock)
        self._dynamic_lookup_generation: dict[str, int] = {}
        self._dynamic_lookup_completed: dict[str, int] = {}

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
                normalized.append(
                    _normalize_grant(grant, expected_principal_id=client_id)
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
            # A newer lookup completed first; use its completed snapshot rather
            # than spuriously denying an otherwise valid overlapping request.
            return self._grants_from_current_snapshot(client_id)
        return tuple(normalized)

    def _grants_from_current_snapshot(self, client_id: str) -> tuple[WorkspaceGrant, ...]:
        with self._version_lock:
            current = self._dynamic_grant_snapshots.get(client_id)
            if current is None or current[0] is None:
                return ()
            return tuple(
                WorkspaceGrant(
                    client_id,
                    workspace,
                    frozenset(WorkspaceOperation(operation) for operation in operations),
                )
                for workspace, operations in current[0]
            )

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
        with self._version_condition:
            # If a newer lookup has started, wait for its result. This preserves
            # revocation ordering without denying the older overlapping request
            # merely because the newer lookup began first.
            while self._dynamic_lookup_generation.get(client_id) != lookup_generation:
                latest = self._dynamic_lookup_generation.get(client_id, 0)
                if self._dynamic_lookup_completed.get(client_id, 0) >= latest:
                    return False
                self._version_condition.wait()

            previous = self._dynamic_grant_snapshots.get(client_id)
            if previous is None:
                revision = 1
            elif previous[0] == snapshot:
                self._dynamic_lookup_completed[client_id] = lookup_generation
                self._version_condition.notify_all()
                return True
            else:
                revision = previous[1] + 1
            self._dynamic_grant_snapshots[client_id] = (snapshot, revision)
            self._dynamic_lookup_completed[client_id] = lookup_generation
            self._version_condition.notify_all()
            return True

    def authorize_workspace_listing(self, context: RequestContext) -> None:
        self._identity_provider.require_active(context)
        if context.transport is TransportKind.AUTHENTICATED_CLIENT:
            dynamic = self._current_client_grants(context.principal_id)
            if (
                context.principal_id not in self._workspace_list_principals
                or not any(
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
        self.authorize_operations(context, workspace, (operation,))

    def authorize_operations(
        self,
        context: RequestContext,
        workspace: str,
        operations: Iterable[WorkspaceOperation],
    ) -> None:
        """Authorize a set of operations against one coherent grant snapshot."""
        self._identity_provider.require_active(context)
        if not isinstance(workspace, str) or not workspace:
            raise DomainError(ErrorCode.PERMISSION_DENIED, "Workspace access is denied.")
        requested = tuple(operations)
        if not requested or any(
            not isinstance(operation, WorkspaceOperation) for operation in requested
        ):
            raise DomainError(ErrorCode.PERMISSION_DENIED, "Unknown workspace operation is denied.")

        if context.transport is TransportKind.AUTHENTICATED_CLIENT:
            dynamic = self._current_client_grants(context.principal_id)
            allowed = frozenset(
                granted_operation
                for grant in dynamic
                if grant.workspace == workspace
                for granted_operation in grant.operations
            )
        else:
            allowed = self._grants.get((context.principal_id, workspace), frozenset())

        if not set(requested).issubset(allowed):
            raise DomainError(
                ErrorCode.PERMISSION_DENIED,
                "The requested operation is not granted for this workspace.",
            )
