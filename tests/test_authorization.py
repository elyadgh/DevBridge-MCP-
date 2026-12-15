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
