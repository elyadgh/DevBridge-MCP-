from __future__ import annotations

import pytest

import devbridge.approval_service as approval_service_module
from devbridge.approval_service import ApprovalContext, ApprovalService
from devbridge.approvals import ApprovalState, ApprovalStore
from devbridge.authorization import WorkspaceGrant, WorkspaceOperation, WorkspacePolicy
from devbridge.commit_validation import CommitValidationService
from devbridge.errors import DomainError, ErrorCode
from devbridge.file_preview import FilePreviewService
from devbridge.identity import LocalIdentityProvider
from devbridge.resource_fingerprint import ResourceFingerprintService
from devbridge.workspaces import Workspace, WorkspaceRegistry


def build_services(tmp_path, *, grants=None):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / "src").mkdir()
    registry = WorkspaceRegistry((Workspace("project", root),))
    identity = LocalIdentityProvider()
    if grants is None:
        grants = frozenset({WorkspaceOperation.FILE_CREATE, WorkspaceOperation.FILE_REPLACE})
    policy = WorkspacePolicy(
        identity,
        (WorkspaceGrant(identity.context.principal_id, "project", frozenset(grants)),),
    )
    fingerprints = ResourceFingerprintService(registry)
    previews = FilePreviewService(fingerprints)
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    return root, registry, identity, policy, fingerprints, previews, store


def approve(prepared, identity, store, monkeypatch):
    context = ApprovalContext.from_local_request(identity, identity.context, prepared.workspace)

    def approve_adapter(actual_store, record, _presentation):
        return actual_store.decide(record.request_id, approved=True)

    monkeypatch.setattr(approval_service_module, "request_trusted_approval", approve_adapter)
    record = ApprovalService(store).request_prepared(context=context, prepared=prepared)
    assert record.state is ApprovalState.APPROVED
    return record


def validator(identity, policy, registry, fingerprints, store):
    return CommitValidationService(
        identity_provider=identity,
        policy=policy,
        registry=registry,
        fingerprints=fingerprints,
        approvals=store,
    )


def test_approved_create_is_revalidated_and_consumed_without_writing(tmp_path, monkeypatch):
    root, registry, identity, policy, fingerprints, previews, store = build_services(tmp_path)
    prepared = previews.prepare_create("project", "src/new.py", "hello\n", policy_version=policy.policy_version)
    record = approve(prepared, identity, store, monkeypatch)

    result = validator(identity, policy, registry, fingerprints, store).consume_approved_prepared(
        request_context=identity.context,
        prepared=prepared,
        request_id=record.request_id,
    )

    assert result.record.state is ApprovalState.CONSUMED
    assert not (root / "src/new.py").exists()


def test_changed_target_invalidates_approved_create(tmp_path, monkeypatch):
    root, registry, identity, policy, fingerprints, previews, store = build_services(tmp_path)
    prepared = previews.prepare_create("project", "src/new.py", "hello\n", policy_version=policy.policy_version)
    record = approve(prepared, identity, store, monkeypatch)
    (root / "src/new.py").write_text("attacker\n", encoding="utf-8")

    with pytest.raises(DomainError) as error:
        validator(identity, policy, registry, fingerprints, store).consume_approved_prepared(
            request_context=identity.context,
            prepared=prepared,
            request_id=record.request_id,
        )

    assert error.value.code is ErrorCode.APPROVAL_INVALID
    assert store.get_request(record.request_id).state is ApprovalState.INVALIDATED
    assert store.audit_events(record.request_id)[-1]["detail"] == "resource_changed"


def test_changed_policy_revoking_permission_invalidates_approved_request(tmp_path, monkeypatch):
    _, registry, identity, policy, fingerprints, previews, store = build_services(tmp_path)
    prepared = previews.prepare_create("project", "src/new.py", "hello\n", policy_version=policy.policy_version)
    record = approve(prepared, identity, store, monkeypatch)
    denied_policy = WorkspacePolicy(
        identity,
        (WorkspaceGrant(identity.context.principal_id, "project", frozenset({WorkspaceOperation.FILE_READ})),),
    )

    with pytest.raises(DomainError) as error:
        validator(identity, denied_policy, registry, fingerprints, store).consume_approved_prepared(
            request_context=identity.context,
            prepared=prepared,
            request_id=record.request_id,
        )

    assert error.value.code is ErrorCode.APPROVAL_INVALID
    assert store.get_request(record.request_id).state is ApprovalState.INVALIDATED
    assert store.audit_events(record.request_id)[-1]["detail"] == "authorization_denied"


def test_policy_version_change_invalidates_even_if_operation_remains_allowed(tmp_path, monkeypatch):
    _, registry, identity, policy, fingerprints, previews, store = build_services(tmp_path)
    prepared = previews.prepare_create("project", "src/new.py", "hello\n", policy_version=policy.policy_version)
    record = approve(prepared, identity, store, monkeypatch)
    changed_policy = WorkspacePolicy(
        identity,
        (WorkspaceGrant(
            identity.context.principal_id,
            "project",
            frozenset({
                WorkspaceOperation.FILE_CREATE,
                WorkspaceOperation.FILE_REPLACE,
                WorkspaceOperation.FILE_READ,
            }),
        ),),
    )

    with pytest.raises(DomainError):
        validator(identity, changed_policy, registry, fingerprints, store).consume_approved_prepared(
            request_context=identity.context,
            prepared=prepared,
            request_id=record.request_id,
        )
    assert store.get_request(record.request_id).state is ApprovalState.INVALIDATED
    assert store.audit_events(record.request_id)[-1]["detail"] == "policy_changed"


def test_forged_or_closed_identity_cannot_consume_approval(tmp_path, monkeypatch):
    _, registry, identity, policy, fingerprints, previews, store = build_services(tmp_path)
    prepared = previews.prepare_create("project", "src/new.py", "hello\n", policy_version=policy.policy_version)
    record = approve(prepared, identity, store, monkeypatch)
    forged = type(identity.context)(**{
        field: getattr(identity.context, field)
        for field in identity.context.__dataclass_fields__
    })

    with pytest.raises(DomainError):
        validator(identity, policy, registry, fingerprints, store).consume_approved_prepared(
            request_context=forged,
            prepared=prepared,
            request_id=record.request_id,
        )
    assert store.get_request(record.request_id).state is ApprovalState.APPROVED

    identity.close()
    with pytest.raises(DomainError):
        validator(identity, policy, registry, fingerprints, store).consume_approved_prepared(
            request_context=identity.context,
            prepared=prepared,
            request_id=record.request_id,
        )
    assert store.get_request(record.request_id).state is ApprovalState.APPROVED


def test_changed_existing_file_invalidates_replace_approval(tmp_path, monkeypatch):
    root, registry, identity, policy, fingerprints, previews, store = build_services(tmp_path)
    target = root / "src" / "replace.py"
    target.write_text("before\n", encoding="utf-8")
    prepared = previews.prepare_replace(
        "project", "src/replace.py", "after\n", policy_version=policy.policy_version
    )
    record = approve(prepared, identity, store, monkeypatch)
    target.write_text("changed-after-approval\n", encoding="utf-8")

    with pytest.raises(DomainError):
        validator(identity, policy, registry, fingerprints, store).consume_approved_prepared(
            request_context=identity.context,
            prepared=prepared,
            request_id=record.request_id,
        )
    assert store.get_request(record.request_id).state is ApprovalState.INVALIDATED


def test_unknown_operation_invalidates_approved_request(tmp_path, monkeypatch):
    _, registry, identity, policy, fingerprints, previews, store = build_services(tmp_path)
    prepared = previews.prepare_create("project", "src/new.py", "hello\n", policy_version=policy.policy_version)
    record = approve(prepared, identity, store, monkeypatch)
    forged = type(prepared)(
        workspace=prepared.workspace,
        operation="file.delete",
        relative_path=prepared.relative_path,
        resource_fingerprint=prepared.resource_fingerprint,
        policy_version=prepared.policy_version,
        arguments_json=prepared.arguments_json,
        presentation_target=prepared.presentation_target,
        presentation_effect=prepared.presentation_effect,
        presentation_preview=prepared.presentation_preview,
        presentation_impact=prepared.presentation_impact,
    )

    with pytest.raises(DomainError):
        validator(identity, policy, registry, fingerprints, store).consume_approved_prepared(
            request_context=identity.context,
            prepared=forged,
            request_id=record.request_id,
        )
    assert store.get_request(record.request_id).state is ApprovalState.INVALIDATED
