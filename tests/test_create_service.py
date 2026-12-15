from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from devbridge.approval_service import ApprovalService
from devbridge.approvals import ApprovalState, ApprovalStore
from devbridge.authorization import WorkspaceGrant, WorkspaceOperation, WorkspacePolicy
from devbridge.commit_validation import CommitValidationService
from devbridge.create_journal import CreateFileIdentity, CreateTransactionJournal, CreateTransactionState
from devbridge.create_service import CreateApplicationService
from devbridge.errors import DomainError
from devbridge.file_preview import FilePreviewService
from devbridge.identity import LocalIdentityProvider
from devbridge.resource_fingerprint import ResourceFingerprintService
from devbridge.workspaces import Workspace, WorkspaceRegistry
from devbridge.windows_native_api import WindowsFileIdentity


PARENT_CHAIN = ("0000000000000001:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",)


class FakeJournalledAdapter:
    def __init__(self):
        self.calls = []

    def create(self, workspace_root, transaction_id, content, *, journal):
        self.calls.append((workspace_root, transaction_id, content))
        identity = CreateFileIdentity(1, "b" * 32)
        journal.mark_stage_created(transaction_id, stage_identity=identity)
        journal.mark_ready(
            transaction_id,
            stage_identity=identity,
            observed_sha256=hashlib.sha256(content).hexdigest(),
            observed_size_bytes=len(content),
        )
        journal.mark_published(transaction_id, published_identity=identity)
        return SimpleNamespace(
            identity=WindowsFileIdentity(1, bytes.fromhex("b" * 32)),
            size_bytes=len(content),
            sha256=hashlib.sha256(content).hexdigest(),
        )


def build_service(tmp_path: Path, monkeypatch, *, approve=True, read_only=False, clock=None):
    root = tmp_path / "workspace"
    root.mkdir()
    identity = LocalIdentityProvider()
    registry = WorkspaceRegistry((Workspace("project", root),))
    if read_only:
        policy = WorkspacePolicy.read_only(identity, ("project",))
    else:
        policy = WorkspacePolicy(
            identity,
            (
                WorkspaceGrant(
                    principal_id=identity.context.principal_id,
                    workspace="project",
                    operations=frozenset(
                        {
                            WorkspaceOperation.DIRECTORY_LIST,
                            WorkspaceOperation.FILE_READ,
                            WorkspaceOperation.FILE_CREATE,
                        }
                    ),
                ),
            ),
            workspace_list_principals=(identity.context.principal_id,),
        )

    fingerprints = ResourceFingerprintService(registry)
    monkeypatch.setattr(
        "devbridge.resource_fingerprint._windows_parent_handle_identities",
        lambda _root, _parts: PARENT_CHAIN,
    )
    previews = FilePreviewService(fingerprints)
    store = (
        ApprovalStore(tmp_path / "approvals.sqlite3", clock=clock)
        if clock is not None
        else ApprovalStore(tmp_path / "approvals.sqlite3")
    )

    def trusted_ui(approval_store, record, _presentation):
        return approval_store.decide(record.request_id, approved=approve)

    monkeypatch.setattr("devbridge.approval_service.request_trusted_approval", trusted_ui)
    approval_service = ApprovalService(store)
    commit_validation = CommitValidationService(
        identity_provider=identity,
        policy=policy,
        registry=registry,
        fingerprints=fingerprints,
        approvals=store,
    )
    journal = CreateTransactionJournal(tmp_path / "create.sqlite3")
    adapter = FakeJournalledAdapter()
    service_options = {} if clock is None else {"clock": clock}
    service = CreateApplicationService(
        identity_provider=identity,
        policy=policy,
        registry=registry,
        previews=previews,
        approval_service=approval_service,
        commit_validation=commit_validation,
        journal=journal,
        adapter=adapter,
        **service_options,
    )
    return identity, root, store, journal, adapter, service


def test_create_service_requires_trusted_approval_and_consumes_it_once(tmp_path: Path, monkeypatch):
    identity, root, store, journal, adapter, service = build_service(tmp_path, monkeypatch)
    content = "print('approved')\n"

    approval = service.prepare_and_request_approval(
        request_context=identity.context,
        workspace="project",
        relative_path="new.py",
        content=content,
    )

    assert approval.state is ApprovalState.APPROVED
    assert approval.preview
    assert approval.target == "project/new.py"
    assert adapter.calls == []

    result = service.commit_approved(
        request_context=identity.context,
        request_id=approval.request_id,
    )

    assert result.workspace == "project"
    assert result.relative_path == "new.py"
    assert result.size_bytes == len(content.encode("utf-8"))
    assert result.sha256 == hashlib.sha256(content.encode("utf-8")).hexdigest()
    assert len(adapter.calls) == 1
    assert journal.get(result.transaction_id).state is CreateTransactionState.PUBLISHED
    assert store.get_request(approval.request_id).state is ApprovalState.CONSUMED

    with pytest.raises(DomainError):
        service.commit_approved(
            request_context=identity.context,
            request_id=approval.request_id,
        )


def test_read_only_policy_denies_create_before_showing_approval_ui(tmp_path: Path, monkeypatch):
    identity, _root, store, journal, adapter, service = build_service(
        tmp_path,
        monkeypatch,
        read_only=True,
    )

    with pytest.raises(DomainError):
        service.prepare_and_request_approval(
            request_context=identity.context,
            workspace="project",
            relative_path="new.py",
            content="print('denied')\n",
        )

    assert adapter.calls == []
    assert journal.list_recovery_candidates() == ()


def test_rejected_approval_never_creates_a_journal_transaction(tmp_path: Path, monkeypatch):
    identity, _root, store, journal, adapter, service = build_service(
        tmp_path,
        monkeypatch,
        approve=False,
    )

    approval = service.prepare_and_request_approval(
        request_context=identity.context,
        workspace="project",
        relative_path="new.py",
        content="print('rejected')\n",
    )

    assert approval.state is ApprovalState.REJECTED
    with pytest.raises(DomainError):
        service.commit_approved(
            request_context=identity.context,
            request_id=approval.request_id,
        )
    assert adapter.calls == []
    assert journal.list_recovery_candidates() == ()


def test_resource_change_after_approval_invalidates_without_journalling(tmp_path: Path, monkeypatch):
    identity, root, store, journal, adapter, service = build_service(tmp_path, monkeypatch)

    approval = service.prepare_and_request_approval(
        request_context=identity.context,
        workspace="project",
        relative_path="new.py",
        content="print('approved')\n",
    )
    (root / "new.py").write_text("created by another process", encoding="utf-8")

    with pytest.raises(DomainError):
        service.commit_approved(
            request_context=identity.context,
            request_id=approval.request_id,
        )

    assert store.get_request(approval.request_id).state is ApprovalState.INVALIDATED
    assert adapter.calls == []
    assert journal.list_recovery_candidates() == ()


def test_foreign_process_context_cannot_consume_another_context_preview(tmp_path: Path, monkeypatch):
    identity, _root, store, journal, adapter, service = build_service(tmp_path, monkeypatch)
    approval = service.prepare_and_request_approval(
        request_context=identity.context,
        workspace="project",
        relative_path="new.py",
        content="print('approved')\n",
    )
    foreign_identity = LocalIdentityProvider()

    with pytest.raises(DomainError):
        service.commit_approved(
            request_context=foreign_identity.context,
            request_id=approval.request_id,
        )

    assert store.get_request(approval.request_id).state is ApprovalState.APPROVED
    assert adapter.calls == []
    result = service.commit_approved(
        request_context=identity.context,
        request_id=approval.request_id,
    )
    assert journal.get(result.transaction_id).state is CreateTransactionState.PUBLISHED


def test_service_close_revokes_in_memory_approved_preview(tmp_path: Path, monkeypatch):
    identity, _root, _store, journal, adapter, service = build_service(tmp_path, monkeypatch)
    approval = service.prepare_and_request_approval(
        request_context=identity.context,
        workspace="project",
        relative_path="new.py",
        content="print('approved')\n",
    )
    service.close()

    with pytest.raises(DomainError):
        service.commit_approved(
            request_context=identity.context,
            request_id=approval.request_id,
        )

    assert adapter.calls == []
    assert journal.list_recovery_candidates() == ()


def test_create_preview_refuses_existing_target_before_requesting_approval(tmp_path: Path, monkeypatch):
    identity, root, store, journal, adapter, service = build_service(tmp_path, monkeypatch)
    (root / "already.py").write_text("keep", encoding="utf-8")

    with pytest.raises(DomainError):
        service.prepare_and_request_approval(
            request_context=identity.context,
            workspace="project",
            relative_path="already.py",
            content="overwrite attempt",
        )

    assert adapter.calls == []
    assert journal.list_recovery_candidates() == ()


def test_expired_approved_preview_is_removed_before_commit(tmp_path: Path, monkeypatch):
    class Clock:
        def __init__(self):
            self.value = 1_800_000_000.0

        def __call__(self):
            return self.value

        def advance(self, seconds):
            self.value += seconds

    clock = Clock()
    identity, _root, store, journal, adapter, service = build_service(
        tmp_path,
        monkeypatch,
        clock=clock,
    )
    approval = service.prepare_and_request_approval(
        request_context=identity.context,
        workspace="project",
        relative_path="new.py",
        content="print('approved')\\n",
    )
    clock.advance(121)

    with pytest.raises(DomainError):
        service.commit_approved(
            request_context=identity.context,
            request_id=approval.request_id,
        )

    assert store.get_request(approval.request_id).state is ApprovalState.EXPIRED
    assert adapter.calls == []
    assert journal.list_recovery_candidates() == ()
