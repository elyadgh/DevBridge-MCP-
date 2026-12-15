from __future__ import annotations

import pytest

import devbridge.approval_service as approval_service
from devbridge.approval_service import ApprovalContext, ApprovalService, ApprovalServiceError
from devbridge.approvals import ApprovalState, ApprovalStore
from devbridge.file_preview import FilePreviewService
from devbridge.identity import LocalIdentityProvider
from devbridge.resource_fingerprint import ResourceFingerprintService
from devbridge.workspaces import Workspace, WorkspaceRegistry
from devbridge.windows_approval_ipc import ApprovalPresentation


def presentation() -> ApprovalPresentation:
    return ApprovalPresentation(
        target="src/example.py",
        effect="Creates one new text file.",
        preview="--- /dev/null\n+++ src/example.py\n+print('hello')",
        impact="Creates one new file; no existing file is overwritten.",
    )


def test_service_binds_server_context_and_records_trusted_decision(tmp_path, monkeypatch) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    context = ApprovalContext("chatgpt-local", "session-1", "project")
    observed: dict[str, object] = {}

    def approve_adapter(actual_store, record, shown):
        observed["record"] = record
        observed["presentation"] = shown
        return actual_store.decide(record.request_id, approved=True)

    monkeypatch.setattr(approval_service, "request_trusted_approval", approve_adapter)
    result = ApprovalService(store).request(
        context=context,
        operation="create_text_file",
        arguments={"path": "src/example.py", "content": "print('hello')"},
        resource_fingerprint="missing",
        presentation=presentation(),
    )

    assert result.state is ApprovalState.APPROVED
    assert result.client_id == "chatgpt-local"
    assert result.session_id == "session-1"
    assert result.workspace == "project"
    assert result.operation == "create_text_file"
    assert result.arguments["path"] == "src/example.py"
    assert observed["presentation"] == presentation()


def test_service_request_prepared_binds_generated_preview_and_fingerprint(tmp_path, monkeypatch) -> None:
    (tmp_path / "src").mkdir()
    registry = WorkspaceRegistry((Workspace("project", tmp_path),))
    prepared = FilePreviewService(ResourceFingerprintService(registry)).prepare_create(
        "project", "src/new.py", "print('ok')\n", policy_version="policy-v1"
    )
    identity = LocalIdentityProvider()
    context = ApprovalContext.from_local_request(identity, identity.context, "project")
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    observed = {}

    def approve_adapter(actual_store, record, shown):
        observed["record"] = record
        observed["presentation"] = shown
        return actual_store.decide(record.request_id, approved=True)

    monkeypatch.setattr(approval_service, "request_trusted_approval", approve_adapter)
    result = ApprovalService(store).request_prepared(context=context, prepared=prepared)

    assert result.state is ApprovalState.APPROVED
    assert result.operation == "file.create"
    assert result.arguments == prepared.approval_arguments()
    assert result.resource_fingerprint == prepared.resource_fingerprint
    assert observed["presentation"].preview == prepared.presentation_preview


def test_request_prepared_rejects_workspace_mismatch(tmp_path):
    (tmp_path / "src").mkdir()
    registry = WorkspaceRegistry((Workspace("project", tmp_path),))
    prepared = FilePreviewService(ResourceFingerprintService(registry)).prepare_create(
        "project", "src/new.py", "new", policy_version="p"
    )
    store = ApprovalStore(tmp_path / "approvals.sqlite3")

    with pytest.raises(ApprovalServiceError, match="workspace"):
        ApprovalService(store).request_prepared(
            context=ApprovalContext("local", "session", "other"),
            prepared=prepared,
        )


def test_service_rejects_request_when_decision_adapter_fails(tmp_path, monkeypatch) -> None:
    store = ApprovalStore(tmp_path / "approvals.sqlite3")
    request_ids = []

    def broken_adapter(_store, record, _shown):
        request_ids.append(record.request_id)
        raise RuntimeError("UI launch failed")

    monkeypatch.setattr(approval_service, "request_trusted_approval", broken_adapter)
    with pytest.raises(RuntimeError, match="UI launch failed"):
        ApprovalService(store).request(
            context=ApprovalContext("local", "session", "project"),
            operation="create_text_file",
            arguments={"path": "new.txt"},
            resource_fingerprint="missing",
            presentation=presentation(),
        )

    assert len(request_ids) == 1
    rejected = store.get_request(request_ids[0])
    assert rejected.state is ApprovalState.REJECTED
    assert store.audit_events(request_ids[0])[-1]["state"] == ApprovalState.REJECTED.value


def test_context_rejects_empty_or_control_character_identity() -> None:
    with pytest.raises(ValueError, match="client_id"):
        ApprovalContext("", "session", "workspace")
    with pytest.raises(ValueError, match="session_id"):
        ApprovalContext("client", "bad\nsession", "workspace")


def test_service_rejects_non_server_context(tmp_path) -> None:
    service = ApprovalService(ApprovalStore(tmp_path / "approvals.sqlite3"))
    with pytest.raises(TypeError, match="server-created"):
        service.request(
            context={"client_id": "model-controlled"},  # type: ignore[arg-type]
            operation="create_text_file",
            arguments={"path": "new.txt"},
            resource_fingerprint="missing",
            presentation=presentation(),
        )


def test_local_context_factory_rejects_forged_or_closed_session():
    identity = LocalIdentityProvider()
    forged = type(identity.context)(**{
        field: getattr(identity.context, field)
        for field in identity.context.__dataclass_fields__
    })
    with pytest.raises(Exception):
        ApprovalContext.from_local_request(identity, forged, "project")
    identity.close()
    with pytest.raises(Exception):
        ApprovalContext.from_local_request(identity, identity.context, "project")
