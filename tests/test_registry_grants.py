from pathlib import Path

import pytest

from devbridge.authorization import WorkspaceOperation, WorkspacePolicy
from devbridge.client_authentication import ClientAuthenticationService
from devbridge.client_registry import ClientRegistryConflict, ClientRegistryStore
from devbridge.client_sessions import ClientSessionProvider
from devbridge.credentials import issue_credential
from devbridge.errors import DomainError, ErrorCode
from devbridge.registry_grants import RegistryWorkspaceGrantProvider


def test_registry_provider_supplies_current_grants_to_policy(tmp_path: Path) -> None:
    registry = ClientRegistryStore(tmp_path / "clients.sqlite3")
    issued = issue_credential()
    registry.provision_client(
        client_id="remote-a",
        display_label="Remote A",
        credential_id=issued.credential_id,
        secret_digest=issued.secret_digest,
        expires_at=None,
    )
    registry.set_workspace_grants("remote-a", {"project": ["file.read"]})
    sessions = ClientSessionProvider(ClientAuthenticationService(registry))
    context = sessions.create_session(issued.bearer_token)
    policy = WorkspacePolicy(
        sessions,
        (),
        dynamic_client_grants=RegistryWorkspaceGrantProvider(registry),
    )

    policy.authorize(context, "project", WorkspaceOperation.FILE_READ)
    with pytest.raises(DomainError) as error:
        policy.authorize(context, "project", WorkspaceOperation.FILE_CREATE)
    assert error.value.code is ErrorCode.PERMISSION_DENIED


def test_registry_provider_observes_grant_revocation_on_next_authorization(tmp_path: Path) -> None:
    registry = ClientRegistryStore(tmp_path / "clients.sqlite3")
    issued = issue_credential()
    registry.provision_client(
        client_id="remote-a",
        display_label="Remote A",
        credential_id=issued.credential_id,
        secret_digest=issued.secret_digest,
        expires_at=None,
    )
    registry.set_workspace_grants("remote-a", {"project": ["file.create"]})
    sessions = ClientSessionProvider(ClientAuthenticationService(registry))
    context = sessions.create_session(issued.bearer_token)
    policy = WorkspacePolicy(
        sessions,
        (),
        dynamic_client_grants=RegistryWorkspaceGrantProvider(registry),
    )

    policy.authorize(context, "project", WorkspaceOperation.FILE_CREATE)
    registry.set_workspace_grants("remote-a", {"project": ["file.read"]})

    with pytest.raises(DomainError) as error:
        policy.authorize(context, "project", WorkspaceOperation.FILE_CREATE)
    assert error.value.code is ErrorCode.PERMISSION_DENIED


def test_registry_provider_fails_closed_for_inactive_client(tmp_path: Path) -> None:
    registry = ClientRegistryStore(tmp_path / "clients.sqlite3")
    provider = RegistryWorkspaceGrantProvider(registry)

    with pytest.raises(ClientRegistryConflict):
        provider("missing-client")
