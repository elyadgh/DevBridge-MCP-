from __future__ import annotations

import hashlib
import os
import sys

import pytest

from devbridge.approvals import ApprovalState, ApprovalStore
from devbridge.authorization import WorkspaceGrant, WorkspaceOperation, WorkspacePolicy
from devbridge.commit_validation import CommitValidationService
from devbridge.errors import DomainError, ErrorCode
from devbridge.file_preview import FilePreviewService
from devbridge.identity import LocalIdentityProvider
from devbridge.replace_journal import ReplaceState, ReplaceTransactionJournal
from devbridge.replace_service import ReplaceApplicationService
from devbridge.resource_fingerprint import ResourceFingerprintService
from devbridge.workspaces import Workspace, WorkspaceRegistry

pytestmark = pytest.mark.skipif(
    sys.platform != "win32",
    reason="The approved replace application service requires Windows native HANDLE operations.",
)

TARGET = "settings.txt"
OLD = b"original configuration\n"
NEW_TEXT = "replacement configuration\nسلام"
NEW = NEW_TEXT.encode("utf-8")
OLD_HASH = hashlib.sha256(OLD).hexdigest()
NEW_HASH = hashlib.sha256(NEW).hexdigest()


class AutoApprovePreparedService:
    """Test double for the trusted UI transport; store and commit validation remain real."""

    def __init__(self, store: ApprovalStore):
        self.store = store
        self.requests = 0

    def request_prepared(self, *, context, prepared):
        self.requests += 1
        record = self.store.create_request(
            client_id=context.client_id,
            session_id=context.session_id,
            workspace=context.workspace,
            operation=prepared.operation,
            arguments=prepared.approval_arguments(),
            resource_fingerprint=prepared.resource_fingerprint,
        )
        return self.store.decide(record.request_id, approved=True)


def make_service(tmp_path, old_bytes=OLD):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / TARGET).write_bytes(old_bytes)
    identity = LocalIdentityProvider()
    policy = WorkspacePolicy(
        identity,
        (
            WorkspaceGrant(
                principal_id=identity.context.principal_id,
                workspace="project",
                operations=frozenset({WorkspaceOperation.FILE_REPLACE}),
            ),
        ),
    )
    registry = WorkspaceRegistry((Workspace("project", root, True),))
    fingerprints = ResourceFingerprintService(registry)
    previews = FilePreviewService(fingerprints)
    approvals = ApprovalStore(tmp_path / "approvals.sqlite3")
    journal = ReplaceTransactionJournal(tmp_path / "replace.sqlite3")
    fake = AutoApprovePreparedService(approvals)
    commit_validation = CommitValidationService(
        identity_provider=identity,
        policy=policy,
        registry=registry,
        fingerprints=fingerprints,
        approvals=approvals,
    )
    service = ReplaceApplicationService(
        identity_provider=identity,
        policy=policy,
        registry=registry,
        previews=previews,
        approval_service=fake,
        approval_store=approvals,
        commit_validation=commit_validation,
        journal=journal,
    )
    return root, identity, policy, approvals, journal, fake, service


def test_replace_service_previews_approves_and_publishes_with_backup(tmp_path):
    root, identity, _policy, approvals, journal, fake, service = make_service(tmp_path)
    try:
        prepared = service.prepare_and_request_approval(
            request_context=identity.context,
            workspace="project",
            relative_path=TARGET,
            content=NEW_TEXT,
        )
        assert prepared.state is ApprovalState.APPROVED
        assert prepared.request_id
        assert "-original configuration" in prepared.preview
        assert "+replacement configuration" in prepared.preview
        assert fake.requests == 1

        result = service.commit_approved(
            request_context=identity.context,
            request_id=prepared.request_id,
        )
        final = journal.get(result.transaction_id)
        assert final.state is ReplaceState.PUBLISHED
        assert result.sha256 == NEW_HASH
        assert result.original_sha256 == OLD_HASH
        assert (root / TARGET).read_bytes() == NEW
        backup = root / result.backup_relative_path
        assert backup.read_bytes() == OLD
        assert final.backup_identity == final.original_identity
        assert approvals.get_request(prepared.request_id).state is ApprovalState.CONSUMED
    finally:
        service.close()


def test_replace_service_rejects_resource_change_after_approval(tmp_path):
    root, identity, _policy, approvals, journal, _fake, service = make_service(tmp_path)
    try:
        prepared = service.prepare_and_request_approval(
            request_context=identity.context,
            workspace="project",
            relative_path=TARGET,
            content=NEW_TEXT,
        )
        (root / TARGET).write_bytes(b"external change")

        with pytest.raises(DomainError) as error:
            service.commit_approved(
                request_context=identity.context,
                request_id=prepared.request_id,
            )
        assert error.value.code is ErrorCode.APPROVAL_INVALID
        assert approvals.get_request(prepared.request_id).state is ApprovalState.INVALIDATED
        assert journal.list_recovery_candidates() == ()
        assert (root / TARGET).read_bytes() == b"external change"
    finally:
        service.close()


def test_replace_service_detects_identical_content_file_identity_swap(tmp_path):
    root, identity, _policy, approvals, journal, _fake, service = make_service(tmp_path)
    try:
        prepared = service.prepare_and_request_approval(
            request_context=identity.context,
            workspace="project",
            relative_path=TARGET,
            content=NEW_TEXT,
        )
        replacement = root / "new-object.tmp"
        replacement.write_bytes(OLD)
        (root / TARGET).unlink()
        replacement.rename(root / TARGET)

        with pytest.raises(DomainError) as error:
            service.commit_approved(
                request_context=identity.context,
                request_id=prepared.request_id,
            )
        assert error.value.code is ErrorCode.APPROVAL_INVALID
        assert approvals.get_request(prepared.request_id).state is ApprovalState.INVALIDATED
        assert journal.list_recovery_candidates() == ()
        assert (root / TARGET).read_bytes() == OLD
    finally:
        service.close()


def test_replace_service_supports_original_files_larger_than_stage_limit(tmp_path):
    old = b"large existing text file\n" * 3000
    root, identity, _policy, approvals, journal, _fake, service = make_service(tmp_path, old_bytes=old)
    try:
        prepared = service.prepare_and_request_approval(
            request_context=identity.context,
            workspace="project",
            relative_path=TARGET,
            content=NEW_TEXT,
        )
        result = service.commit_approved(
            request_context=identity.context,
            request_id=prepared.request_id,
        )
        assert journal.get(result.transaction_id).state is ReplaceState.PUBLISHED
        assert (root / TARGET).read_bytes() == NEW
        assert (root / result.backup_relative_path).read_bytes() == old
        assert result.original_sha256 == hashlib.sha256(old).hexdigest()
        assert approvals.get_request(prepared.request_id).state is ApprovalState.CONSUMED
    finally:
        service.close()


def test_replace_service_requires_file_replace_grant(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / TARGET).write_bytes(OLD)
    identity = LocalIdentityProvider()
    policy = WorkspacePolicy(identity, ())
    registry = WorkspaceRegistry((Workspace("project", root, True),))
    fingerprints = ResourceFingerprintService(registry)
    approvals = ApprovalStore(tmp_path / "approvals.sqlite3")
    journal = ReplaceTransactionJournal(tmp_path / "replace.sqlite3")
    fake = AutoApprovePreparedService(approvals)
    service = ReplaceApplicationService(
        identity_provider=identity,
        policy=policy,
        registry=registry,
        previews=FilePreviewService(fingerprints),
        approval_service=fake,
        approval_store=approvals,
        commit_validation=CommitValidationService(
            identity_provider=identity,
            policy=policy,
            registry=registry,
            fingerprints=fingerprints,
            approvals=approvals,
        ),
        journal=journal,
    )
    try:
        with pytest.raises(DomainError) as error:
            service.prepare_and_request_approval(
                request_context=identity.context,
                workspace="project",
                relative_path=TARGET,
                content=NEW_TEXT,
            )
        assert error.value.code is ErrorCode.PERMISSION_DENIED
        assert fake.requests == 0
    finally:
        service.close()
