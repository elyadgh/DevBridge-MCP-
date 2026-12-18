import pytest

from devbridge.authorization import WorkspaceOperation, WorkspacePolicy
from devbridge.errors import DomainError
from devbridge.identity import LocalIdentityProvider


def make_policy() -> tuple[LocalIdentityProvider, WorkspacePolicy]:
    identity = LocalIdentityProvider()
    policy = WorkspacePolicy.read_only(identity, ("project-a", "project-b"))
    return identity, policy


def test_read_only_policy_allows_listing_and_reads_for_registered_workspaces() -> None:
    identity, policy = make_policy()
    context = identity.context

    policy.authorize_workspace_listing(context)
    policy.authorize(context, "project-a", WorkspaceOperation.DIRECTORY_LIST)
    policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)


@pytest.mark.parametrize(
    "operation",
    [
        WorkspaceOperation.FILE_CREATE,
        WorkspaceOperation.FILE_REPLACE,
        WorkspaceOperation.FILE_MOVE,
        WorkspaceOperation.FILE_DELETE,
    ],
)
def test_read_only_policy_denies_every_mutation(operation: WorkspaceOperation) -> None:
    identity, policy = make_policy()

    with pytest.raises(DomainError):
        policy.authorize(identity.context, "project-a", operation)


def test_grant_does_not_cross_workspace_boundaries() -> None:
    identity = LocalIdentityProvider()
    policy = WorkspacePolicy.read_only(identity, ("project-a",))

    with pytest.raises(DomainError):
        policy.authorize(identity.context, "project-b", WorkspaceOperation.FILE_READ)


def test_unknown_operation_fails_closed() -> None:
    identity, policy = make_policy()

    with pytest.raises(DomainError):
        policy.authorize(identity.context, "project-a", "file.delete")  # type: ignore[arg-type]


def test_forged_context_fails_closed() -> None:
    identity, policy = make_policy()
    forged = type(identity.context)(**{
        field: getattr(identity.context, field)
        for field in identity.context.__dataclass_fields__
    })

    with pytest.raises(DomainError):
        policy.authorize(forged, "project-a", WorkspaceOperation.FILE_READ)


def test_policy_version_is_deterministic_and_changes_with_grants() -> None:
    first_identity = LocalIdentityProvider()
    second_identity = LocalIdentityProvider()
    first = WorkspacePolicy.read_only(first_identity, ("project-a", "project-b"))
    same = WorkspacePolicy.read_only(second_identity, ("project-b", "project-a"))
    changed = WorkspacePolicy.read_only(LocalIdentityProvider(), ("project-a",))

    assert first.policy_version == same.policy_version
    assert first.policy_version != changed.policy_version



class _AuthenticatedIdentity:
    def require_active(self, context) -> None:
        assert context.transport.value == "authenticated_client"

    def run_if_active(self, context, action):
        self.require_active(context)
        return action()


def _authenticated_context():
    from devbridge.identity import IdentityAssurance, RequestContext, TransportKind

    return RequestContext(
        principal_id="client-a",
        session_id="session-a",
        server_instance_id="server-a",
        transport=TransportKind.AUTHENTICATED_CLIENT,
        identity_assurance=IdentityAssurance.VERIFIED_BEARER_CREDENTIAL,
        created_at=1.0,
        credential_id="credential-a",
    )


def test_authenticated_client_uses_current_dynamic_workspace_grants() -> None:
    from devbridge.authorization import WorkspaceGrant

    context = _authenticated_context()
    current = [
        WorkspaceGrant(
            "client-a",
            "project-a",
            frozenset({WorkspaceOperation.FILE_READ, WorkspaceOperation.WORKSPACE_LIST}),
        )
    ]
    policy = WorkspacePolicy(
        _AuthenticatedIdentity(),
        (),
        workspace_list_principals=("client-a",),
        dynamic_client_grants=lambda client_id: current if client_id == "client-a" else (),
    )

    policy.authorize_workspace_listing(context)
    policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)
    with pytest.raises(DomainError):
        policy.authorize(context, "project-a", WorkspaceOperation.FILE_CREATE)

    current.clear()
    with pytest.raises(DomainError):
        policy.authorize_workspace_listing(context)
    with pytest.raises(DomainError):
        policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)


def test_authenticated_client_without_dynamic_grant_provider_is_denied() -> None:
    policy = WorkspacePolicy(_AuthenticatedIdentity(), ())
    context = _authenticated_context()

    with pytest.raises(DomainError):
        policy.authorize_workspace_listing(context)
    with pytest.raises(DomainError):
        policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)


def test_authenticated_client_dynamic_grant_provider_failure_fails_closed() -> None:
    def unavailable(_client_id):
        raise RuntimeError("registry unavailable")

    policy = WorkspacePolicy(
        _AuthenticatedIdentity(),
        (),
        dynamic_client_grants=unavailable,
    )
    context = _authenticated_context()

    with pytest.raises(DomainError):
        policy.authorize_workspace_listing(context)
    with pytest.raises(DomainError):
        policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)


def test_malformed_dynamic_grants_fail_closed_for_listing_and_access() -> None:
    policy = WorkspacePolicy(
        _AuthenticatedIdentity(),
        (),
        dynamic_client_grants=lambda _client_id: ("project-a",),  # type: ignore[arg-type]
    )
    context = _authenticated_context()

    with pytest.raises(DomainError):
        policy.authorize_workspace_listing(context)
    with pytest.raises(DomainError):
        policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)



def test_dynamic_grant_change_updates_policy_version_even_when_access_remains_allowed() -> None:
    from devbridge.authorization import WorkspaceGrant

    context = _authenticated_context()
    current = [
        WorkspaceGrant(
            "client-a",
            "project-a",
            frozenset({WorkspaceOperation.FILE_READ}),
        )
    ]
    policy = WorkspacePolicy(
        _AuthenticatedIdentity(),
        (),
        dynamic_client_grants=lambda _client_id: tuple(current),
    )

    policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)
    original_version = policy.policy_version_for(context)

    current[:] = [
        WorkspaceGrant(
            "client-a",
            "project-a",
            frozenset({WorkspaceOperation.FILE_READ, WorkspaceOperation.FILE_CREATE}),
        )
    ]
    policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)

    assert policy.policy_version_for(context) != original_version


def test_authenticated_client_listing_requires_explicit_workspace_list_operation() -> None:
    from devbridge.authorization import WorkspaceGrant

    context = _authenticated_context()
    policy = WorkspacePolicy(
        _AuthenticatedIdentity(),
        (),
        workspace_list_principals=("client-a",),
        dynamic_client_grants=lambda _client_id: (
            WorkspaceGrant(
                "client-a",
                "project-a",
                frozenset({WorkspaceOperation.PROCESS_EXECUTE}),
            ),
        ),
    )

    with pytest.raises(DomainError):
        policy.authorize_workspace_listing(context)


def test_authenticated_client_never_falls_back_to_local_static_grants() -> None:
    from devbridge.authorization import WorkspaceGrant

    context = _authenticated_context()
    policy = WorkspacePolicy(
        _AuthenticatedIdentity(),
        (
            WorkspaceGrant(
                "client-a",
                "project-a",
                frozenset({WorkspaceOperation.FILE_READ}),
            ),
        ),
        workspace_list_principals=("client-a",),
        dynamic_client_grants=lambda _client_id: (),
    )

    with pytest.raises(DomainError):
        policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)
    with pytest.raises(DomainError):
        policy.authorize_workspace_listing(context)


def test_non_iterable_dynamic_grant_operations_fail_closed_and_are_reported(caplog) -> None:
    from devbridge.authorization import WorkspaceGrant

    context = _authenticated_context()
    malformed = WorkspaceGrant(
        "client-a",
        "project-a",
        True,  # type: ignore[arg-type]
    )
    policy = WorkspacePolicy(
        _AuthenticatedIdentity(),
        (),
        dynamic_client_grants=lambda _client_id: (malformed,),
    )

    with caplog.at_level("ERROR", logger="devbridge.authorization"):
        with pytest.raises(DomainError):
            policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)

    assert "Dynamic workspace grant lookup or validation failed" in caplog.text


def test_dynamic_grant_provider_failure_is_logged_and_fails_closed(caplog) -> None:
    def unavailable(_client_id):
        raise RuntimeError("registry unavailable")

    policy = WorkspacePolicy(
        _AuthenticatedIdentity(),
        (),
        dynamic_client_grants=unavailable,
    )

    with caplog.at_level("ERROR", logger="devbridge.authorization"):
        with pytest.raises(DomainError):
            policy.authorize(_authenticated_context(), "project-a", WorkspaceOperation.FILE_READ)

    assert "registry unavailable" in caplog.text



def test_dynamic_provider_failure_and_recovery_never_resurrect_old_policy_version() -> None:
    from devbridge.authorization import WorkspaceGrant

    context = _authenticated_context()
    available = True
    grant = WorkspaceGrant(
        "client-a",
        "project-a",
        frozenset({WorkspaceOperation.FILE_READ}),
    )

    def provider(_client_id):
        if not available:
            raise RuntimeError("temporary registry outage")
        return (grant,)

    policy = WorkspacePolicy(
        _AuthenticatedIdentity(),
        (),
        dynamic_client_grants=provider,
    )

    policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)
    original_version = policy.policy_version_for(context)

    available = False
    with pytest.raises(DomainError):
        policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)
    unavailable_version = policy.policy_version_for(context)
    assert unavailable_version != original_version

    available = True
    policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)
    recovered_version = policy.policy_version_for(context)
    assert recovered_version != original_version
    assert recovered_version != unavailable_version


def test_dynamic_grant_aba_transition_changes_policy_version() -> None:
    from devbridge.authorization import WorkspaceGrant

    context = _authenticated_context()
    grants = [
        WorkspaceGrant(
            "client-a",
            "project-a",
            frozenset({WorkspaceOperation.FILE_READ}),
        )
    ]
    policy = WorkspacePolicy(
        _AuthenticatedIdentity(),
        (),
        dynamic_client_grants=lambda _client_id: tuple(grants),
    )

    policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)
    original_version = policy.policy_version_for(context)

    grants[:] = [
        WorkspaceGrant(
            "client-a",
            "project-a",
            frozenset({WorkspaceOperation.FILE_CREATE}),
        )
    ]
    with pytest.raises(DomainError):
        policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)
    changed_version = policy.policy_version_for(context)
    assert changed_version != original_version

    grants[:] = [
        WorkspaceGrant(
            "client-a",
            "project-a",
            frozenset({WorkspaceOperation.FILE_READ}),
        )
    ]
    policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)
    restored_version = policy.policy_version_for(context)
    assert restored_version != original_version
    assert restored_version != changed_version



def test_one_clients_first_dynamic_lookup_does_not_change_another_clients_version() -> None:
    from dataclasses import replace
    from devbridge.authorization import WorkspaceGrant

    context_a = _authenticated_context()
    context_b = replace(
        context_a,
        principal_id="client-b",
        session_id="session-b",
        credential_id="credential-b",
    )
    grants = {
        "client-a": (
            WorkspaceGrant(
                "client-a",
                "project-a",
                frozenset({WorkspaceOperation.FILE_READ}),
            ),
        ),
        "client-b": (
            WorkspaceGrant(
                "client-b",
                "project-b",
                frozenset({WorkspaceOperation.FILE_READ}),
            ),
        ),
    }
    policy = WorkspacePolicy(
        _AuthenticatedIdentity(),
        (),
        dynamic_client_grants=lambda client_id: grants[client_id],
    )

    policy.authorize(context_a, "project-a", WorkspaceOperation.FILE_READ)
    a_version = policy.policy_version_for(context_a)

    policy.authorize(context_b, "project-b", WorkspaceOperation.FILE_READ)

    assert policy.policy_version_for(context_a) == a_version


def test_stale_concurrent_dynamic_lookup_cannot_overwrite_newer_revocation() -> None:
    from threading import Event, Lock, Thread
    from devbridge.authorization import WorkspaceGrant

    context = _authenticated_context()
    first_lookup_started = Event()
    release_first_lookup = Event()
    call_count = 0
    call_count_lock = Lock()
    grant = WorkspaceGrant(
        "client-a",
        "project-a",
        frozenset({WorkspaceOperation.FILE_READ}),
    )

    def provider(_client_id):
        nonlocal call_count
        with call_count_lock:
            call_count += 1
            current_call = call_count
        if current_call == 1:
            first_lookup_started.set()
            assert release_first_lookup.wait(timeout=5)
            return (grant,)
        return ()

    policy = WorkspacePolicy(
        _AuthenticatedIdentity(),
        (),
        dynamic_client_grants=provider,
    )
    first_result = []

    def older_request():
        try:
            policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)
            first_result.append("allowed")
        except DomainError:
            first_result.append("denied")

    thread = Thread(target=older_request)
    thread.start()
    assert first_lookup_started.wait(timeout=5)

    with pytest.raises(DomainError):
        policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)
    revoked_version = policy.policy_version_for(context)

    release_first_lookup.set()
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert first_result == ["denied"]
    assert policy.policy_version_for(context) == revoked_version



def test_compound_authorization_uses_one_dynamic_grant_snapshot() -> None:
    from devbridge.authorization import WorkspaceGrant

    context = _authenticated_context()
    lookups = 0

    def provider(_client_id):
        nonlocal lookups
        lookups += 1
        return (
            WorkspaceGrant(
                "client-a",
                "project-a",
                frozenset({
                    WorkspaceOperation.FILE_REPLACE,
                    WorkspaceOperation.FILE_RECOVER,
                }),
            ),
        )

    policy = WorkspacePolicy(
        _AuthenticatedIdentity(),
        (),
        dynamic_client_grants=provider,
    )

    policy.authorize_operations(
        context,
        "project-a",
        (WorkspaceOperation.FILE_REPLACE, WorkspaceOperation.FILE_RECOVER),
    )

    assert lookups == 1


def test_overlapping_same_client_lookup_uses_newer_valid_snapshot() -> None:
    from threading import Event, Lock, Thread
    from devbridge.authorization import WorkspaceGrant

    context = _authenticated_context()
    first_lookup_started = Event()
    release_first_lookup = Event()
    call_count = 0
    call_lock = Lock()
    grant = WorkspaceGrant(
        "client-a",
        "project-a",
        frozenset({WorkspaceOperation.FILE_READ}),
    )

    def provider(_client_id):
        nonlocal call_count
        with call_lock:
            call_count += 1
            current_call = call_count
        if current_call == 1:
            first_lookup_started.set()
            assert release_first_lookup.wait(timeout=5)
        return (grant,)

    policy = WorkspacePolicy(
        _AuthenticatedIdentity(),
        (),
        dynamic_client_grants=provider,
    )
    first_result = []

    def older_request():
        try:
            policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)
            first_result.append("allowed")
        except DomainError:
            first_result.append("denied")

    thread = Thread(target=older_request)
    thread.start()
    assert first_lookup_started.wait(timeout=5)

    policy.authorize(context, "project-a", WorkspaceOperation.FILE_READ)
    release_first_lookup.set()
    thread.join(timeout=5)

    assert not thread.is_alive()
    assert first_result == ["allowed"]
