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
            frozenset({WorkspaceOperation.FILE_READ}),
        )
    ]
    policy = WorkspacePolicy(
        _AuthenticatedIdentity(),
        (),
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
