"""Concurrent multi-client isolation and capacity regression tests."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from pathlib import Path

import pytest

from devbridge.authorization import WorkspaceOperation, WorkspacePolicy
from devbridge.client_authentication import ClientAuthenticationService
from devbridge.client_registry import ClientRegistryStore
from devbridge.client_sessions import ClientSessionProvider
from devbridge.credentials import issue_credential
from devbridge.errors import DomainError, ErrorCode
from devbridge.registry_grants import RegistryWorkspaceGrantProvider


def _provision(registry: ClientRegistryStore, client_id: str):
    issued = issue_credential()
    registry.provision_client(
        client_id=client_id,
        display_label=client_id,
        credential_id=issued.credential_id,
        secret_digest=issued.secret_digest,
        expires_at=None,
    )
    return issued


def test_two_clients_keep_workspace_grants_isolated_during_parallel_requests(
    tmp_path: Path,
) -> None:
    registry = ClientRegistryStore(tmp_path / "clients.sqlite3")
    client_a = _provision(registry, "client-a")
    client_b = _provision(registry, "client-b")
    registry.set_workspace_grants("client-a", {"workspace-a": ["file.read"]})
    registry.set_workspace_grants("client-b", {"workspace-b": ["file.read"]})

    sessions = ClientSessionProvider(ClientAuthenticationService(registry))
    context_a = sessions.create_session(client_a.bearer_token)
    context_b = sessions.create_session(client_b.bearer_token)
    policy = WorkspacePolicy(
        sessions,
        (),
        dynamic_client_grants=RegistryWorkspaceGrantProvider(registry),
    )
    start = Barrier(2)

    def exercise(context, allowed_workspace: str, denied_workspace: str) -> str:
        start.wait(timeout=5)
        policy.authorize(context, allowed_workspace, WorkspaceOperation.FILE_READ)
        with pytest.raises(DomainError) as error:
            policy.authorize(context, denied_workspace, WorkspaceOperation.FILE_READ)
        assert error.value.code is ErrorCode.PERMISSION_DENIED
        return context.principal_id

    with ThreadPoolExecutor(max_workers=2) as executor:
        future_a = executor.submit(exercise, context_a, "workspace-a", "workspace-b")
        future_b = executor.submit(exercise, context_b, "workspace-b", "workspace-a")
        assert future_a.result(timeout=10) == "client-a"
        assert future_b.result(timeout=10) == "client-b"

    assert sessions.authenticate_request(
        client_a.bearer_token, context_a.session_id
    ) is context_a
    assert sessions.authenticate_request(
        client_b.bearer_token, context_b.session_id
    ) is context_b
    with pytest.raises(DomainError) as error:
        sessions.authenticate_request(client_b.bearer_token, context_a.session_id)
    assert error.value.code is ErrorCode.PERMISSION_DENIED


def test_concurrent_session_creation_cannot_exceed_per_client_limit(
    tmp_path: Path,
) -> None:
    registry = ClientRegistryStore(tmp_path / "clients.sqlite3")
    client = _provision(registry, "client-a")
    sessions = ClientSessionProvider(
        ClientAuthenticationService(registry),
        max_sessions=4,
        max_sessions_per_client=1,
    )
    start = Barrier(2)

    def create():
        start.wait(timeout=5)
        try:
            return sessions.create_session(client.bearer_token)
        except DomainError as error:
            return error.code

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = [future.result(timeout=10) for future in (
            executor.submit(create),
            executor.submit(create),
        )]

    contexts = [outcome for outcome in outcomes if not isinstance(outcome, ErrorCode)]
    errors = [outcome for outcome in outcomes if isinstance(outcome, ErrorCode)]
    assert len(contexts) == 1
    assert errors == [ErrorCode.RESOURCE_LIMIT]
    assert sessions.active_session_count == 1
