from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Event
from pathlib import Path

import pytest

from devbridge.approvals import ApprovalConflict, ApprovalState, ApprovalStore, ApprovalStoreError
from devbridge.authorization import WorkspaceGrant, WorkspaceOperation, WorkspacePolicy
from devbridge.client_authentication import ClientAuthenticationService
from devbridge.client_registry import ClientRegistryStore
from devbridge.client_sessions import ClientSessionProvider
from devbridge.credentials import issue_credential
from devbridge.errors import DomainError, ErrorCode
from devbridge.identity import IdentityAssurance, TransportKind


class Clock:
    def __init__(self) -> None:
        self.monotonic_value = 100.0
        self.wall_value = 1_800_000_000.0

    def monotonic(self) -> float:
        return self.monotonic_value

    def wall(self) -> float:
        return self.wall_value

    def advance(self, seconds: float) -> None:
        self.monotonic_value += seconds
        self.wall_value += seconds


def setup_provider(
    tmp_path: Path,
    *,
    max_sessions: int = 10,
    max_sessions_per_client: int = 5,
    idle_timeout_seconds: float = 10,
    absolute_timeout_seconds: float = 30,
):
    clock = Clock()
    store = ClientRegistryStore(tmp_path / "clients.sqlite3", clock=clock.wall)
    issued = issue_credential()
    store.provision_client(
        client_id="client-a",
        display_label="Client A",
        credential_id=issued.credential_id,
        secret_digest=issued.secret_digest,
        expires_at=None,
    )
    authentication = ClientAuthenticationService(store)
    provider = ClientSessionProvider(
        authentication,
        idle_timeout_seconds=idle_timeout_seconds,
        absolute_timeout_seconds=absolute_timeout_seconds,
        max_sessions=max_sessions,
        max_sessions_per_client=max_sessions_per_client,
        monotonic_clock=clock.monotonic,
        wall_clock=clock.wall,
    )
    return store, clock, issued, provider


def add_client(store: ClientRegistryStore, client_id: str):
    issued = issue_credential()
    store.provision_client(
        client_id=client_id,
        display_label=client_id,
        credential_id=issued.credential_id,
        secret_digest=issued.secret_digest,
        expires_at=None,
    )
    return issued


def test_session_is_server_owned_and_bound_to_verified_credential(tmp_path: Path) -> None:
    _store, _clock, issued, provider = setup_provider(tmp_path)
    context = provider.create_session(issued.bearer_token)

    assert context.principal_id == "client-a"
    assert context.credential_id == issued.credential_id
    assert context.transport is TransportKind.AUTHENTICATED_CLIENT
    assert context.identity_assurance is IdentityAssurance.VERIFIED_BEARER_CREDENTIAL
    assert provider.authenticate_request(issued.bearer_token, context.session_id) is context
    provider.require_active(context)


def test_session_rejects_another_clients_credential(tmp_path: Path) -> None:
    store, _clock, issued, provider = setup_provider(tmp_path)
    other = add_client(store, "client-b")
    context = provider.create_session(issued.bearer_token)

    with pytest.raises(DomainError) as error:
        provider.authenticate_request(other.bearer_token, context.session_id)
    assert error.value.code is ErrorCode.PERMISSION_DENIED


def test_session_rejects_rotated_credential_for_same_client(tmp_path: Path) -> None:
    store, _clock, issued, provider = setup_provider(tmp_path)
    context = provider.create_session(issued.bearer_token)
    rotated = issue_credential()
    store.rotate_credential(
        client_id="client-a",
        credential_id=rotated.credential_id,
        secret_digest=rotated.secret_digest,
    )

    with pytest.raises(DomainError) as error:
        provider.authenticate_request(rotated.bearer_token, context.session_id)
    assert error.value.code is ErrorCode.PERMISSION_DENIED


def test_session_rejects_revoked_credential_during_service_revalidation(tmp_path: Path) -> None:
    store, _clock, issued, provider = setup_provider(tmp_path)
    context = provider.create_session(issued.bearer_token)
    store.revoke_credential(issued.credential_id)

    with pytest.raises(DomainError) as error:
        provider.require_active(context)
    assert error.value.code is ErrorCode.PERMISSION_DENIED
    assert provider.active_session_count == 0


def test_session_rejects_disabled_client(tmp_path: Path) -> None:
    store, _clock, issued, provider = setup_provider(tmp_path)
    context = provider.create_session(issued.bearer_token)
    store.disable_client("client-a")

    with pytest.raises(DomainError):
        provider.require_active(context)


def test_idle_timeout_expires_at_exact_boundary(tmp_path: Path) -> None:
    _store, clock, issued, provider = setup_provider(tmp_path, idle_timeout_seconds=10)
    context = provider.create_session(issued.bearer_token)
    clock.advance(10)

    with pytest.raises(DomainError):
        provider.authenticate_request(issued.bearer_token, context.session_id)
    assert provider.active_session_count == 0


def test_absolute_timeout_is_not_extended_by_activity(tmp_path: Path) -> None:
    _store, clock, issued, provider = setup_provider(
        tmp_path, idle_timeout_seconds=10, absolute_timeout_seconds=30
    )
    context = provider.create_session(issued.bearer_token)
    clock.advance(9)
    provider.authenticate_request(issued.bearer_token, context.session_id)
    clock.advance(9)
    provider.authenticate_request(issued.bearer_token, context.session_id)
    clock.advance(12)

    with pytest.raises(DomainError):
        provider.authenticate_request(issued.bearer_token, context.session_id)


def test_context_copy_and_unknown_session_id_are_rejected(tmp_path: Path) -> None:
    _store, _clock, issued, provider = setup_provider(tmp_path)
    context = provider.create_session(issued.bearer_token)

    with pytest.raises(DomainError):
        provider.require_active(replace(context))
    with pytest.raises(DomainError):
        provider.authenticate_request(issued.bearer_token, "unknown-session")


def test_session_can_be_closed_only_with_exact_context_object(tmp_path: Path) -> None:
    _store, _clock, issued, provider = setup_provider(tmp_path)
    context = provider.create_session(issued.bearer_token)

    assert provider.close_session(replace(context)) is False
    assert provider.close_session(context) is True
    assert provider.active_session_count == 0
    with pytest.raises(DomainError):
        provider.require_active(context)


def test_provider_shutdown_revokes_all_sessions_and_restart_has_no_sessions(tmp_path: Path) -> None:
    _store, clock, issued, provider = setup_provider(tmp_path)
    context = provider.create_session(issued.bearer_token)
    provider.close()

    with pytest.raises(DomainError):
        provider.authenticate_request(issued.bearer_token, context.session_id)

    replacement = ClientSessionProvider(
        ClientAuthenticationService(_store),
        monotonic_clock=clock.monotonic,
        wall_clock=clock.wall,
    )
    with pytest.raises(DomainError):
        replacement.authenticate_request(issued.bearer_token, context.session_id)


def test_per_client_session_limit_is_enforced(tmp_path: Path) -> None:
    _store, _clock, issued, provider = setup_provider(
        tmp_path, max_sessions=4, max_sessions_per_client=1
    )
    provider.create_session(issued.bearer_token)

    with pytest.raises(DomainError) as error:
        provider.create_session(issued.bearer_token)
    assert error.value.code is ErrorCode.RESOURCE_LIMIT


def test_global_session_limit_is_enforced(tmp_path: Path) -> None:
    store, _clock, issued, provider = setup_provider(
        tmp_path, max_sessions=1, max_sessions_per_client=1
    )
    other = add_client(store, "client-b")
    provider.create_session(issued.bearer_token)

    with pytest.raises(DomainError) as error:
        provider.create_session(other.bearer_token)
    assert error.value.code is ErrorCode.RESOURCE_LIMIT


@pytest.mark.parametrize(
    "kwargs",
    [
        {"idle_timeout_seconds": 0},
        {"idle_timeout_seconds": float("inf")},
        {"idle_timeout_seconds": 31, "absolute_timeout_seconds": 30},
        {"max_sessions": 0},
        {"max_sessions_per_client": 9, "max_sessions": 8},
    ],
)
def test_invalid_session_limits_are_rejected(tmp_path: Path, kwargs: dict[str, object]) -> None:
    store, _clock, _issued, _provider = setup_provider(tmp_path)
    authentication = ClientAuthenticationService(store)
    with pytest.raises(ValueError):
        ClientSessionProvider(authentication, **kwargs)


def test_invalid_token_does_not_create_session(tmp_path: Path) -> None:
    _store, _clock, _issued, provider = setup_provider(tmp_path)

    with pytest.raises(DomainError):
        provider.create_session("invalid")
    assert provider.active_session_count == 0


def test_session_context_works_with_default_deny_workspace_policy(tmp_path: Path) -> None:
    _store, _clock, issued, provider = setup_provider(tmp_path)
    context = provider.create_session(issued.bearer_token)
    policy = WorkspacePolicy(
        provider,
        (),
        dynamic_client_grants=lambda client_id: (
            [
                WorkspaceGrant(
                    principal_id="client-a",
                    workspace="project",
                    operations=frozenset({WorkspaceOperation.FILE_READ}),
                )
            ]
            if client_id == "client-a"
            else []
        ),
    )

    policy.authorize(context, "project", WorkspaceOperation.FILE_READ)
    with pytest.raises(DomainError):
        policy.authorize(context, "project", WorkspaceOperation.FILE_DELETE)
    with pytest.raises(DomainError):
        policy.authorize(context, "other-project", WorkspaceOperation.FILE_READ)


def test_rotation_reclaims_old_session_before_per_client_capacity_check(
    tmp_path: Path,
) -> None:
    store, _clock, issued, provider = setup_provider(
        tmp_path, max_sessions=4, max_sessions_per_client=1
    )
    old_context = provider.create_session(issued.bearer_token)
    rotated = issue_credential()
    store.rotate_credential(
        client_id="client-a",
        credential_id=rotated.credential_id,
        secret_digest=rotated.secret_digest,
    )

    new_context = provider.create_session(rotated.bearer_token)

    assert new_context.credential_id == rotated.credential_id
    assert provider.active_session_count == 1
    with pytest.raises(DomainError):
        provider.require_active(old_context)


def test_revocation_reclaims_session_after_failed_request_authentication(
    tmp_path: Path,
) -> None:
    store, _clock, issued, provider = setup_provider(tmp_path)
    context = provider.create_session(issued.bearer_token)
    store.revoke_credential(issued.credential_id)

    with pytest.raises(DomainError):
        provider.authenticate_request(issued.bearer_token, context.session_id)

    assert provider.active_session_count == 0


def test_global_capacity_reclaims_sessions_for_disabled_clients(tmp_path: Path) -> None:
    store, _clock, issued, provider = setup_provider(
        tmp_path, max_sessions=1, max_sessions_per_client=1
    )
    other = add_client(store, "client-b")
    provider.create_session(issued.bearer_token)
    store.disable_client("client-a")

    context = provider.create_session(other.bearer_token)

    assert context.principal_id == "client-b"
    assert provider.active_session_count == 1


def test_active_session_count_prunes_revoked_credentials(tmp_path: Path) -> None:
    store, _clock, issued, provider = setup_provider(tmp_path)
    provider.create_session(issued.bearer_token)
    store.revoke_credential(issued.credential_id)

    assert provider.active_session_count == 0



def test_commit_lease_runs_action_for_active_session(tmp_path: Path) -> None:
    _store, _clock, issued, provider = setup_provider(tmp_path)
    context = provider.create_session(issued.bearer_token)

    assert provider.run_if_active(context, lambda: "published") == "published"


def test_commit_lease_rejects_revoked_credential_without_running_action(tmp_path: Path) -> None:
    store, _clock, issued, provider = setup_provider(tmp_path)
    context = provider.create_session(issued.bearer_token)
    store.revoke_credential(issued.credential_id)
    called = False

    def action() -> None:
        nonlocal called
        called = True

    with pytest.raises(DomainError) as error:
        provider.run_if_active(context, action)
    assert error.value.code is ErrorCode.PERMISSION_DENIED
    assert called is False


def test_closing_session_invalidates_only_its_pending_and_approved_requests(
    tmp_path: Path,
) -> None:
    store, _clock, issued, _provider = setup_provider(tmp_path)
    approvals = ApprovalStore(tmp_path / "approvals.sqlite3")
    provider = ClientSessionProvider(
        ClientAuthenticationService(store),
        approval_store=approvals,
    )
    context = provider.create_session(issued.bearer_token)
    other_context = provider.create_session(issued.bearer_token)

    pending = approvals.create_request(
        client_id=context.principal_id,
        session_id=context.session_id,
        workspace="project",
        operation="file.create",
        arguments={"path": "a.py"},
        resource_fingerprint="sha256:a",
    )
    approved = approvals.create_request(
        client_id=context.principal_id,
        session_id=context.session_id,
        workspace="project",
        operation="file.create",
        arguments={"path": "b.py"},
        resource_fingerprint="sha256:b",
    )
    approvals.decide(approved.request_id, approved=True)
    other = approvals.create_request(
        client_id=other_context.principal_id,
        session_id=other_context.session_id,
        workspace="project",
        operation="file.create",
        arguments={"path": "c.py"},
        resource_fingerprint="sha256:c",
    )
    approvals.decide(other.request_id, approved=True)

    assert provider.close_session(context) is True
    assert approvals.get_request(pending.request_id).state is ApprovalState.INVALIDATED
    assert approvals.get_request(approved.request_id).state is ApprovalState.INVALIDATED
    assert approvals.get_request(other.request_id).state is ApprovalState.APPROVED
    with pytest.raises(ApprovalConflict):
        approvals.decide(pending.request_id, approved=True)
    provider.require_active(other_context)


def test_session_close_fails_closed_when_approval_cleanup_fails(
    tmp_path: Path,
    monkeypatch,
) -> None:
    store, _clock, issued, _provider = setup_provider(tmp_path)
    approvals = ApprovalStore(tmp_path / "approvals.sqlite3")
    provider = ClientSessionProvider(
        ClientAuthenticationService(store),
        approval_store=approvals,
    )
    context = provider.create_session(issued.bearer_token)

    def fail_cleanup(*_args, **_kwargs):
        raise ApprovalStoreError("simulated storage outage")

    monkeypatch.setattr(approvals, "invalidate_session_approvals", fail_cleanup)

    with pytest.raises(DomainError) as error:
        provider.close_session(context)
    assert error.value.code is ErrorCode.OPERATION_FAILED
    assert provider.active_session_count == 0
    with pytest.raises(DomainError):
        provider.require_active(context)


def test_session_close_waits_for_an_in_flight_commit_before_invalidating_approval(
    tmp_path: Path,
) -> None:
    store, _clock, issued, _provider = setup_provider(tmp_path)
    approvals = ApprovalStore(tmp_path / "approvals.sqlite3")
    provider = ClientSessionProvider(
        ClientAuthenticationService(store),
        approval_store=approvals,
    )
    context = provider.create_session(issued.bearer_token)
    request = approvals.create_request(
        client_id=context.principal_id,
        session_id=context.session_id,
        workspace="project",
        operation="file.create",
        arguments={"path": "safe.py"},
        resource_fingerprint="sha256:safe",
    )
    approvals.decide(request.request_id, approved=True)
    commit_entered = Event()
    release_commit = Event()
    close_started = Event()

    def protected_commit() -> str:
        commit_entered.set()
        assert release_commit.wait(3)
        return "committed"

    def close() -> bool:
        close_started.set()
        return provider.close_session(context)

    with ThreadPoolExecutor(max_workers=2) as executor:
        commit_future = executor.submit(provider.run_if_active, context, protected_commit)
        assert commit_entered.wait(3)
        close_future = executor.submit(close)
        assert close_started.wait(3)
        assert not close_future.done()
        release_commit.set()
        assert commit_future.result(timeout=3) == "committed"
        assert close_future.result(timeout=3) is True

    assert approvals.get_request(request.request_id).state is ApprovalState.INVALIDATED


def test_workspace_operation_commit_lease_allows_current_grant(tmp_path: Path) -> None:
    store, _clock, issued, provider = setup_provider(tmp_path)
    store.set_workspace_grants("client-a", {"project": ["file.create"]})
    context = provider.create_session(issued.bearer_token)
    called = []

    result = provider.run_if_workspace_operation_active(
        context,
        "project",
        "file.create",
        lambda: called.append("committed") or "ok",
    )

    assert result == "ok"
    assert called == ["committed"]


def test_workspace_operation_commit_lease_denies_missing_or_revoked_grant(tmp_path: Path) -> None:
    store, _clock, issued, provider = setup_provider(tmp_path)
    store.set_workspace_grants("client-a", {"project": ["file.create"]})
    context = provider.create_session(issued.bearer_token)
    store.set_workspace_grants("client-a", {"project": ["file.read"]})
    called = []

    with pytest.raises(DomainError) as error:
        provider.run_if_workspace_operation_active(
            context,
            "project",
            "file.create",
            lambda: called.append("must-not-run"),
        )

    assert error.value.code is ErrorCode.PERMISSION_DENIED
    assert called == []


def test_workspace_operation_commit_lease_serializes_grant_revocation(tmp_path: Path) -> None:
    store, _clock, issued, provider = setup_provider(tmp_path)
    store.set_workspace_grants("client-a", {"project": ["file.create"]})
    context = provider.create_session(issued.bearer_token)
    entered = Event()
    release = Event()
    finished = []

    def commit():
        entered.set()
        assert release.wait(timeout=5)
        finished.append("commit")

    with ThreadPoolExecutor(max_workers=2) as executor:
        future = executor.submit(
            provider.run_if_workspace_operation_active,
            context,
            "project",
            "file.create",
            commit,
        )
        assert entered.wait(timeout=5)
        revoke = executor.submit(
            store.set_workspace_grants,
            "client-a",
            {"project": ["file.read"]},
        )
        assert not revoke.done()
        release.set()
        future.result(timeout=5)
        revoke.result(timeout=5)

    assert finished == ["commit"]


@pytest.mark.parametrize("workspace_lease", [False, True])
def test_commit_lease_refreshes_idle_timeout_after_action(tmp_path: Path, workspace_lease: bool) -> None:
    store, clock, issued, provider = setup_provider(tmp_path, idle_timeout_seconds=10)
    if workspace_lease:
        store.set_workspace_grants("client-a", {"project": ["file.create"]})
    context = provider.create_session(issued.bearer_token)

    def commit() -> str:
        clock.advance(11)
        return "committed"

    if workspace_lease:
        result = provider.run_if_workspace_operation_active(
            context, "project", "file.create", commit
        )
    else:
        result = provider.run_if_active(context, commit)

    assert result == "committed"
    provider.require_active(context)


def test_registry_outage_is_distinguished_from_invalid_credentials(tmp_path: Path, monkeypatch) -> None:
    _store, _clock, issued, provider = setup_provider(tmp_path)

    def unavailable(_token: str):
        from devbridge.client_authentication import ClientAuthenticationError
        raise ClientAuthenticationError(
            "Client authentication is temporarily unavailable.",
            unavailable=True,
        )

    monkeypatch.setattr(provider._authentication, "authenticate", unavailable)
    with pytest.raises(DomainError) as error:
        provider.create_session(issued.bearer_token)
    assert error.value.code is ErrorCode.OPERATION_FAILED
