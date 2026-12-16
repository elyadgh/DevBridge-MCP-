from __future__ import annotations

import hashlib
import sys

import pytest

from devbridge.approvals import ApprovalState, ApprovalStore
from devbridge.authorization import WorkspaceGrant, WorkspaceOperation, WorkspacePolicy
from devbridge.errors import DomainError, ErrorCode
from devbridge.identity import LocalIdentityProvider
from devbridge.replace_journal import ReplaceState, ReplaceTransactionJournal
from devbridge.replace_recovery import RecoveryAction
from devbridge.replace_recovery_service import ReplaceRecoveryApplicationService
from devbridge.windows_native_fs_create import WindowsStagedFile
from devbridge.windows_native_fs_replace_spike import WindowsReplaceTarget
from devbridge.windows_native_fs_resolver import WindowsDirectoryChain
from devbridge.workspaces import Workspace, WorkspaceRegistry

pytestmark = pytest.mark.skipif(
    sys.platform != "win32",
    reason="The recovery application service depends on Windows HANDLE observation and approval execution.",
)

TARGET = "settings.txt"
STAGE = ".__devbridge_replace_stage__" + "a" * 32
BACKUP = ".__devbridge_replace_backup__" + "b" * 32
OLD = b"original settings\n"
NEW = b"replacement settings\n"
OLD_HASH = hashlib.sha256(OLD).hexdigest()
NEW_HASH = hashlib.sha256(NEW).hexdigest()


class AutoApproveService:
    """Test double for the trusted desktop approval transport only."""

    def __init__(self, store: ApprovalStore):
        self.store = store
        self.requests = 0

    def request(self, *, context, operation, arguments, resource_fingerprint, presentation):
        self.requests += 1
        record = self.store.create_request(
            client_id=context.client_id,
            session_id=context.session_id,
            workspace=context.workspace,
            operation=operation,
            arguments=arguments,
            resource_fingerprint=resource_fingerprint,
        )
        return self.store.decide(record.request_id, approved=True)


def make_service(tmp_path, *, operations=None):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / TARGET).write_bytes(OLD)
    identity = LocalIdentityProvider()
    operations = operations or {
        WorkspaceOperation.FILE_REPLACE,
        WorkspaceOperation.FILE_RECOVER,
    }
    policy = WorkspacePolicy(
        identity,
        (
            WorkspaceGrant(
                principal_id=identity.context.principal_id,
                workspace="project",
                operations=frozenset(operations),
            ),
        ),
    )
    registry = WorkspaceRegistry((Workspace("project", root, True),))
    journal = ReplaceTransactionJournal(tmp_path / "replace.sqlite3")
    approvals = ApprovalStore(tmp_path / "approvals.sqlite3")

    with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as parent:
        with WindowsReplaceTarget.open_relative(parent, TARGET) as target:
            native_identity, size, links = target.inspect()
        assert size == len(OLD) and links == 1
        from devbridge.create_journal import CreateFileIdentity
        original = CreateFileIdentity(native_identity.volume_serial, native_identity.file_id.hex())
        record = journal.create(
            workspace="project",
            relative_path=TARGET,
            stage_name=STAGE,
            backup_name=BACKUP,
            parent_identity_chain=parent.identity_chain,
            original_identity=original,
            expected_old_sha256=OLD_HASH,
            expected_old_size_bytes=len(OLD),
            expected_new_sha256=NEW_HASH,
            expected_new_size_bytes=len(NEW),
        )

    fake_approval = AutoApproveService(approvals)
    service = ReplaceRecoveryApplicationService(
        identity_provider=identity,
        policy=policy,
        registry=registry,
        approval_service=fake_approval,
        approval_store=approvals,
        journal=journal,
    )
    return root, identity, policy, registry, journal, approvals, fake_approval, service, record


def test_application_service_prepare_then_commit_consumes_exact_recovery_approval(tmp_path):
    root, identity, _policy, _registry, journal, approvals, fake, service, record = make_service(tmp_path)
    try:
        prepared = service.prepare_and_request_approval(
            request_context=identity.context,
            transaction_id=record.transaction_id,
        )
        assert prepared.action is RecoveryAction.ABORT_NO_STAGE
        assert prepared.state is ApprovalState.APPROVED
        assert prepared.request_id is not None
        assert fake.requests == 1

        result = service.commit_approved(
            request_context=identity.context,
            request_id=prepared.request_id,
        )
        assert result.resulting_state == ReplaceState.ABORTED.value
        assert journal.get(record.transaction_id).state is ReplaceState.ABORTED
        assert (root / TARGET).read_bytes() == OLD
        assert approvals.get_request(prepared.request_id).state is ApprovalState.CONSUMED
    finally:
        service.close()


def test_application_service_revalidates_resource_and_invalidates_stale_approval(tmp_path):
    root, identity, _policy, _registry, journal, approvals, _fake, service, record = make_service(tmp_path)
    try:
        prepared = service.prepare_and_request_approval(
            request_context=identity.context,
            transaction_id=record.transaction_id,
        )
        assert prepared.state is ApprovalState.APPROVED
        (root / TARGET).write_bytes(b"external modification")

        with pytest.raises(DomainError) as error:
            service.commit_approved(
                request_context=identity.context,
                request_id=prepared.request_id,
            )
        assert error.value.code is ErrorCode.APPROVAL_INVALID
        assert approvals.get_request(prepared.request_id).state is ApprovalState.INVALIDATED
        assert journal.get(record.transaction_id).state is ReplaceState.PREPARING
        assert (root / TARGET).read_bytes() == b"external modification"
    finally:
        service.close()


def test_application_service_requires_both_replace_and_recovery_grants(tmp_path):
    (
        _root, identity, _policy, _registry, _journal, _approvals, fake, service, record
    ) = make_service(tmp_path, operations={WorkspaceOperation.FILE_REPLACE})
    try:
        with pytest.raises(DomainError) as error:
            service.prepare_and_request_approval(
                request_context=identity.context,
                transaction_id=record.transaction_id,
            )
        assert error.value.code is ErrorCode.PERMISSION_DENIED
        assert fake.requests == 0
    finally:
        service.close()


def test_application_service_does_not_request_approval_for_manual_review_state(tmp_path):
    root, identity, _policy, _registry, journal, _approvals, fake, service, record = make_service(tmp_path)
    try:
        (root / TARGET).write_bytes(b"changed before recovery preview")
        response = service.prepare_and_request_approval(
            request_context=identity.context,
            transaction_id=record.transaction_id,
        )
        assert response.action is RecoveryAction.MANUAL_REVIEW
        assert response.request_id is None
        assert response.state is None
        assert fake.requests == 0
        assert journal.get(record.transaction_id).state is ReplaceState.PREPARING
    finally:
        service.close()


def test_application_service_uses_fresh_observation_to_remove_exact_stage(tmp_path):
    root, identity, _policy, _registry, journal, approvals, _fake, service, record = make_service(tmp_path)
    try:
        with WindowsDirectoryChain.open_workspace_root(root, deny_delete_share=True) as parent:
            with WindowsStagedFile.create_relative(parent, STAGE) as staged:
                staged.write_all(NEW)
                staged.flush()
                native_identity, size, links = staged.inspect()
            assert size == len(NEW) and links == 1
            from devbridge.create_journal import CreateFileIdentity
            stage_identity = CreateFileIdentity(native_identity.volume_serial, native_identity.file_id.hex())
        record = journal.mark_stage_created(record.transaction_id, stage_identity=stage_identity)
        record = journal.mark_ready(
            record.transaction_id,
            stage_identity=stage_identity,
            observed_sha256=NEW_HASH,
            observed_size_bytes=len(NEW),
        )

        prepared = service.prepare_and_request_approval(
            request_context=identity.context,
            transaction_id=record.transaction_id,
        )
        assert prepared.action is RecoveryAction.REMOVE_EXACT_STAGE
        assert prepared.state is ApprovalState.APPROVED

        result = service.commit_approved(
            request_context=identity.context,
            request_id=prepared.request_id,
        )
        assert result.resulting_state == ReplaceState.ABORTED.value
        assert journal.get(record.transaction_id).state is ReplaceState.ABORTED
        assert not (root / STAGE).exists()
        assert (root / TARGET).read_bytes() == OLD
        assert approvals.get_request(prepared.request_id).state is ApprovalState.CONSUMED
    finally:
        service.close()


def test_application_service_invalidates_approved_request_when_policy_version_changes(tmp_path):
    (
        _root, identity, policy, _registry, journal, approvals, _fake, service, record
    ) = make_service(tmp_path)
    try:
        prepared = service.prepare_and_request_approval(
            request_context=identity.context,
            transaction_id=record.transaction_id,
        )
        assert prepared.state is ApprovalState.APPROVED
        # Rebuild an equivalent grant set with a different workspace-list policy
        # to force a different stable policy version without changing file state.
        service._policy = WorkspacePolicy(
            identity,
            (
                WorkspaceGrant(
                    principal_id=identity.context.principal_id,
                    workspace="project",
                    operations=frozenset({
                        WorkspaceOperation.FILE_REPLACE,
                        WorkspaceOperation.FILE_RECOVER,
                    }),
                ),
            ),
            workspace_list_principals=("different-principal",),
        )
        assert service._policy.policy_version != policy.policy_version
        with pytest.raises(DomainError) as error:
            service.commit_approved(
                request_context=identity.context,
                request_id=prepared.request_id,
            )
        assert error.value.code is ErrorCode.APPROVAL_INVALID
        assert approvals.get_request(prepared.request_id).state is ApprovalState.INVALIDATED
        assert journal.get(record.transaction_id).state is ReplaceState.PREPARING
    finally:
        service.close()


def test_list_recovery_candidates_is_scoped_to_authorized_workspace(tmp_path):
    root, identity, _policy, _registry, journal, _approvals, _fake, service, record = make_service(tmp_path)
    try:
        other = journal.create(
            workspace="other",
            relative_path="secret.txt",
            stage_name=".__devbridge_replace_stage__" + "c" * 32,
            backup_name=".__devbridge_replace_backup__" + "d" * 32,
            parent_identity_chain=record.parent_identity_chain,
            original_identity=record.original_identity,
            expected_old_sha256=OLD_HASH,
            expected_old_size_bytes=len(OLD),
            expected_new_sha256=NEW_HASH,
            expected_new_size_bytes=len(NEW),
        )
        candidates = service.list_recovery_candidates(
            request_context=identity.context,
            workspace="project",
        )
        assert [item["transaction_id"] for item in candidates] == [record.transaction_id]
        assert all(item["workspace"] == "project" for item in candidates)
        assert other.transaction_id not in {item["transaction_id"] for item in candidates}
    finally:
        service.close()
